package directory

import (
	"strings"

	adldap "github.com/otuschhoff/adkit/ldap"
	"github.com/otuschhoff/adkit/schema"
)

const smtpProxyPrefix = "smtp:"

// UserIndexAttributes returns a fresh slice of the Active Directory LDAP
// attribute names consumed by [NewUserIndex].
//
// Special case: employeeNumber and employeeID are NOT in the default Active
// Directory Global Catalog Partial Attribute Set (PAS), so callers correlating
// by employee ID should query an authoritative domain controller
// ([SearchScopeDomain], the default).
func UserIndexAttributes() []string {
	return []string{
		schema.AttrSAMAccountName,
		schema.AttrMail,
		schema.AttrUserPrincipalName,
		schema.AttrProxyAddresses,
		schema.AttrGivenName,
		schema.AttrSurname,
		schema.AttrEmployeeNumber,
		schema.AttrEmployeeID,
	}
}

// UserMatchQuery supplies external record fields (for example from HR, ERP,
// ITSM, or badge systems) to correlate against a [UserIndex]. All fields are
// optional; [UserIndex.Match] evaluates them in strict specificity order.
type UserMatchQuery struct {
	// Login matches sAMAccountName, mail/UPN/proxy email, or UPN local-part.
	// An optional NetBIOS "DOMAIN\" prefix is stripped automatically.
	Login string
	// Email matches mail, userPrincipalName, or smtp:/SMTP: proxyAddresses.
	Email string
	// EmployeeID matches employeeNumber or employeeID, normalizing leading
	// zeros in both directions (e.g. "001042" matches "1042").
	EmployeeID string
	// GivenName and Surname match (givenName, sn) only when both are non-empty
	// and the pair maps unambiguously to a single AD user.
	GivenName string
	Surname   string
}

// UserIndex is an immutable, concurrency-safe, collision-rejecting in-memory
// lookup index built from Active Directory user entries to correlate external
// user records to a lowercased AD sAMAccountName.
//
// Special cases and safety guarantees:
//   - Ambiguity rejection: whenever two distinct sAMAccountName values share
//     the same email, UPN local-part, employee ID, or (givenName, sn), that key
//     is marked ambiguous ("") so [UserIndex.Match] never misattributes a user.
//     Duplicate entries for the same sAMAccountName (case-insensitive) do not
//     mark a key ambiguous.
//   - proxyAddresses: only "smtp:" / "SMTP:" entries are indexed; non-SMTP
//     entries (such as "x500:", "sip:", or empty "smtp:") are ignored.
//   - Leading-zero employee IDs: both the trimmed raw value and the
//     leading-zero-stripped form are indexed; all-zero IDs (e.g. "0000") retain
//     their raw form without collapsing to empty string.
//   - Nil-safe: calling Match or Len on a nil *UserIndex returns "" or 0.
type UserIndex struct {
	count        int
	bySAM        map[string]string // lower(sAMAccountName) -> lower(sAMAccountName)
	byEmail      map[string]string // lower(mail/UPN/smtp proxy) -> sam ("" if ambiguous)
	byUPNPrefix  map[string]string // lower(upn local-part) -> sam ("" if ambiguous)
	byEmployeeID map[string]string // trimmed/zero-stripped employeeNumber/employeeID -> sam ("" if ambiguous)
	byFullName   map[string]string // lower(givenName)+"\x00"+lower(sn) -> sam ("" if ambiguous)
}

// NewUserIndex builds an immutable [UserIndex] from AD user entries (typically
// returned by [SearchUsers] or [*adclient.Client.SearchUsers] with
// [UserIndexAttributes]). Nil entries and entries without sAMAccountName are
// skipped safely.
func NewUserIndex(entries []*adldap.Entry) *UserIndex {
	idx := &UserIndex{
		bySAM:        make(map[string]string, len(entries)),
		byEmail:      make(map[string]string, len(entries)*2),
		byUPNPrefix:  make(map[string]string, len(entries)),
		byEmployeeID: make(map[string]string, len(entries)),
		byFullName:   make(map[string]string, len(entries)),
	}
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		idx.addEntry(entry)
	}
	idx.count = len(idx.bySAM)
	return idx
}

// Len returns the number of distinct AD accounts indexed.
func (idx *UserIndex) Len() int {
	if idx == nil {
		return 0
	}
	return idx.count
}

func (idx *UserIndex) addEntry(entry *adldap.Entry) {
	sam := strings.ToLower(strings.TrimSpace(entry.Text(schema.AttrSAMAccountName)))
	if sam == "" {
		return
	}
	idx.bySAM[sam] = sam

	if mail := strings.ToLower(strings.TrimSpace(entry.Text(schema.AttrMail))); mail != "" {
		putUniqueUserMapping(idx.byEmail, mail, sam)
	}
	if upn := strings.ToLower(strings.TrimSpace(entry.Text(schema.AttrUserPrincipalName))); upn != "" {
		putUniqueUserMapping(idx.byEmail, upn, sam)
		if local, _, ok := strings.Cut(upn, "@"); ok && local != "" {
			putUniqueUserMapping(idx.byUPNPrefix, local, sam)
		}
	}
	for _, proxy := range entry.Texts(schema.AttrProxyAddresses) {
		addr := strings.TrimSpace(proxy)
		if len(addr) > len(smtpProxyPrefix) && strings.EqualFold(addr[:len(smtpProxyPrefix)], smtpProxyPrefix) {
			if clean := strings.ToLower(strings.TrimSpace(addr[len(smtpProxyPrefix):])); clean != "" {
				putUniqueUserMapping(idx.byEmail, clean, sam)
			}
		}
	}
	indexEmployeeID(idx.byEmployeeID, entry.Text(schema.AttrEmployeeNumber), sam)
	indexEmployeeID(idx.byEmployeeID, entry.Text(schema.AttrEmployeeID), sam)

	fn := strings.ToLower(strings.TrimSpace(entry.Text(schema.AttrGivenName)))
	sn := strings.ToLower(strings.TrimSpace(entry.Text(schema.AttrSurname)))
	if fn != "" && sn != "" {
		putUniqueUserMapping(idx.byFullName, fn+"\x00"+sn, sam)
	}
}

func putUniqueUserMapping(m map[string]string, key, sam string) {
	if key == "" || sam == "" {
		return
	}
	if prev, exists := m[key]; !exists {
		m[key] = sam
	} else if !strings.EqualFold(prev, sam) {
		m[key] = "" // mark ambiguous so collisions never misattribute an identity
	}
}

func indexEmployeeID(m map[string]string, raw, sam string) {
	emp := strings.TrimSpace(raw)
	if emp == "" {
		return
	}
	putUniqueUserMapping(m, emp, sam)
	if stripped := strings.TrimLeft(emp, "0"); stripped != "" && stripped != emp {
		putUniqueUserMapping(m, stripped, sam)
	}
}

func (idx *UserIndex) matchLogin(raw string) string {
	login := strings.ToLower(strings.TrimSpace(raw))
	if login == "" {
		return ""
	}
	if _, user, ok := strings.Cut(login, `\`); ok && user != "" {
		login = user
	}
	if sam := idx.bySAM[login]; sam != "" {
		return sam
	}
	if sam := idx.byEmail[login]; sam != "" {
		return sam
	}
	return idx.byUPNPrefix[login]
}

func (idx *UserIndex) matchEmployeeID(raw string) string {
	emp := strings.TrimSpace(raw)
	if emp == "" {
		return ""
	}
	if sam := idx.byEmployeeID[emp]; sam != "" {
		return sam
	}
	if stripped := strings.TrimLeft(emp, "0"); stripped != "" && stripped != emp {
		return idx.byEmployeeID[stripped]
	}
	return ""
}

// Match resolves the most specific unambiguous lowercased AD sAMAccountName
// matching q, or "" when no unambiguous match exists.
//
// Matching precedence:
//  1. q.Login (stripping optional "DOMAIN\") -> sAMAccountName, email/UPN, or UPN local-part.
//  2. q.Email -> mail, userPrincipalName, or smtp:/SMTP: proxyAddresses.
//  3. q.EmployeeID -> employeeNumber or employeeID (exact or leading-zero-normalized).
//  4. (q.GivenName, q.Surname) -> unambiguous exact (givenName, sn).
func (idx *UserIndex) Match(q UserMatchQuery) string {
	if idx == nil {
		return ""
	}
	if sam := idx.matchLogin(q.Login); sam != "" {
		return sam
	}
	if email := strings.ToLower(strings.TrimSpace(q.Email)); email != "" {
		if sam := idx.byEmail[email]; sam != "" {
			return sam
		}
	}
	if sam := idx.matchEmployeeID(q.EmployeeID); sam != "" {
		return sam
	}
	fn := strings.ToLower(strings.TrimSpace(q.GivenName))
	sn := strings.ToLower(strings.TrimSpace(q.Surname))
	if fn != "" && sn != "" {
		return idx.byFullName[fn+"\x00"+sn]
	}
	return ""
}
