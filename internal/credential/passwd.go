package credential

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/kadmin"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	maxSanitizedResultLen = 256
	s2kParamBytes         = 4
)

// KPasswdError represents a structured rejection returned by an RFC 3244
// kpasswd server. Message is sanitized and never contains password bytes.
type KPasswdError struct {
	Code    uint16
	Message string
	Policy  *kadmin.PasswordPolicy
}

// Error returns a concise, redacted description of the kpasswd rejection.
func (e *KPasswdError) Error() string {
	if e == nil {
		return "kpasswd error"
	}
	name := kpasswdResultCodeName(e.Code)
	if e.Message != "" {
		return fmt.Sprintf("kpasswd rejected password change (%s, code %d): %s", name, e.Code, e.Message)
	}
	return fmt.Sprintf("kpasswd rejected password change (%s, code %d)", name, e.Code)
}

func kpasswdResultCodeName(code uint16) string {
	switch code {
	case client.KRB5_KPASSWD_SUCCESS:
		return "KRB5_KPASSWD_SUCCESS"
	case client.KRB5_KPASSWD_MALFORMED:
		return "KRB5_KPASSWD_MALFORMED"
	case client.KRB5_KPASSWD_HARDERROR:
		return "KRB5_KPASSWD_HARDERROR"
	case client.KRB5_KPASSWD_AUTHERROR:
		return "KRB5_KPASSWD_AUTHERROR"
	case client.KRB5_KPASSWD_SOFTERROR:
		return "KRB5_KPASSWD_SOFTERROR"
	case client.KRB5_KPASSWD_ACCESSDENIED:
		return "KRB5_KPASSWD_ACCESSDENIED"
	case client.KRB5_KPASSWD_BAD_VERSION:
		return "KRB5_KPASSWD_BAD_VERSION"
	case client.KRB5_KPASSWD_INITIAL_FLAG_NEEDED:
		return "KRB5_KPASSWD_INITIAL_FLAG_NEEDED"
	default:
		return "UNKNOWN"
	}
}

// PasswordChangeRequest configures one RFC 3244 self-service password change
// followed by KDC AS-REQ verification and PA-ETYPE-INFO2 key derivation.
type PasswordChangeRequest struct {
	Username      string
	Realm         string
	Keytab        *keytab.Keytab
	Password      []byte
	NewPassword   []byte
	Config        *krbconfig.Config
	Transport     KDCTransport
	SendKPasswd   func(ctx context.Context, payload []byte) (reply []byte, serverHost string, err error)
	PinVerifyHost func(host string)
}

// PasswordChangeResult holds newly derived AES encryption keys and verified
// metadata from a successful RFC 3244 password change. Callers must zero
// every KeyValue in Keys once persisted.
type PasswordChangeResult struct {
	Keys          []types.EncryptionKey
	KVNO          uint32
	Salt          string
	KPasswdServer string
	Verified      bool
}

// ErasePasswordChangeResult zeroes all derived encryption keys in result.
func ErasePasswordChangeResult(result *PasswordChangeResult) {
	if result == nil {
		return
	}
	for i := range result.Keys {
		clear(result.Keys[i].KeyValue)
		result.Keys[i].KeyValue = nil
	}
	result.Keys = nil
}

// ChangePassword obtains an initial kadmin/changepw ticket using the principal's
// current keytab or password, executes an RFC 3244 v0xff80 password-change
// exchange with strict AP-REP mutual authentication, and immediately verifies
// the new password via a KDC AS-REQ to capture authoritative PA-ETYPE-INFO2
// salt/s2kparams and KVNO before deriving AES256 and AES128 keys.
func ChangePassword(ctx context.Context, req PasswordChangeRequest) (PasswordChangeResult, error) {
	if err := validatePasswordChangeRequest(ctx, req); err != nil {
		return PasswordChangeResult{}, err
	}
	asRep, err := acquireChgPasswdTicket(ctx, req)
	if err != nil {
		return PasswordChangeResult{}, err
	}
	defer clear(asRep.DecryptedEncPart.Key.KeyValue)

	serverHost, err := sendAndVerifyKPasswd(ctx, req, asRep)
	if err != nil {
		return PasswordChangeResult{}, err
	}

	if req.PinVerifyHost != nil && serverHost != "" {
		req.PinVerifyHost(serverHost)
		defer req.PinVerifyHost("")
	}
	keys, kvno, salt, err := verifyNewPasswordAndDeriveKeys(ctx, req)
	if err != nil {
		for i := range keys {
			clear(keys[i].KeyValue)
		}
		return PasswordChangeResult{}, fmt.Errorf("verify rotated password against KDC: %w", err)
	}
	return PasswordChangeResult{
		Keys:          keys,
		KVNO:          kvno,
		Salt:          salt,
		KPasswdServer: serverHost,
		Verified:      true,
	}, nil
}

func validatePasswordChangeRequest(ctx context.Context, req PasswordChangeRequest) error {
	if ctx == nil {
		return errors.New("password change requires a non-nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start password change: %w", err)
	}
	if strings.TrimSpace(req.Username) == "" || strings.TrimSpace(req.Realm) == "" {
		return errors.New("password change requires username and realm")
	}
	hasKT := req.Keytab != nil
	hasPW := len(req.Password) > 0
	if hasKT == hasPW {
		return errors.New("password change requires exactly one of current Keytab or current Password")
	}
	if len(req.NewPassword) == 0 {
		return errors.New("password change requires a non-empty new password")
	}
	if req.Config == nil || req.Transport == nil || req.SendKPasswd == nil {
		return errors.New("password change requires Config, Transport, and SendKPasswd")
	}
	return nil
}

func acquireChgPasswdTicket(ctx context.Context, req PasswordChangeRequest) (messages.ASRep, error) {
	recorded := &recordedTransport{KDCTransport: req.Transport}
	recorded.SetContext(ctx)
	defer recorded.ClearContext()

	var (
		login *client.Client
		err   error
	)
	if req.Keytab != nil {
		ktClone := cloneKeytabForExchange(req.Keytab)
		login, err = client.NewWithKeytab(
			req.Username, req.Realm, ktClone, req.Config,
			client.DisablePAReqEncPARep(true),
			client.KKDCPClient(&http.Client{Transport: recorded}),
		)
	} else {
		pw := bytes.Clone(req.Password)
		defer clear(pw)
		login, err = client.NewWithPassword(
			req.Username, req.Realm, pw, req.Config,
			client.DisablePAReqEncPARep(true),
			client.KKDCPClient(&http.Client{Transport: recorded}),
		)
	}
	if err != nil {
		return messages.ASRep{}, fmt.Errorf("create Kerberos password-change client: %w", err)
	}
	defer login.Destroy()

	creds := login.Credentials()
	asReq, err := messages.NewASReqForChgPasswd(creds.Domain(), login.Config(), creds.CName())
	if err != nil {
		return messages.ASRep{}, fmt.Errorf("build kadmin/changepw AS-REQ: %w", err)
	}
	if req.Keytab != nil {
		available := req.Keytab.ETypesForPrincipal(keytab.Principal{
			Realm:      creds.Domain(),
			Components: creds.CName().NameString,
			NameType:   creds.CName().NameType,
		})
		asReq.ReqBody.EType = slices.DeleteFunc(slices.Clone(asReq.ReqBody.EType), func(id int32) bool {
			return !slices.Contains(available, id)
		})
		if len(asReq.ReqBody.EType) == 0 {
			return messages.ASRep{}, errors.New("keytab has no supported AES encryption types for principal")
		}
	}

	asRep, err := login.ASExchangeContext(ctx, creds.Domain(), asReq, 0)
	if err != nil {
		clear(asRep.DecryptedEncPart.Key.KeyValue)
		if recorded.Cause() == nil {
			return messages.ASRep{}, errors.Join(ErrAuthentication, err)
		}
		return messages.ASRep{}, transportError(err, recorded)
	}
	if len(asRep.Ticket.SName.NameString) < 2 ||
		!strings.EqualFold(asRep.Ticket.SName.NameString[0], "kadmin") ||
		!strings.EqualFold(asRep.Ticket.SName.NameString[1], "changepw") {
		clear(asRep.DecryptedEncPart.Key.KeyValue)
		return messages.ASRep{}, errors.New("KDC returned unexpected service ticket for password change")
	}
	return asRep, nil
}

func sendAndVerifyKPasswd(ctx context.Context, req PasswordChangeRequest, asRep messages.ASRep) (string, error) {
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, req.Username)
	sessionKey := asRep.DecryptedEncPart.Key

	kreq, auth, err := buildKPasswdRequest(cname, req.Realm, req.NewPassword, asRep.Ticket, sessionKey)
	if err != nil {
		return "", err
	}
	defer clear(auth.SubKey.KeyValue)

	wireReq, err := kreq.Marshal()
	if err != nil {
		return "", fmt.Errorf("marshal kpasswd request: %w", err)
	}
	defer clear(wireReq)

	wireReply, serverHost, err := req.SendKPasswd(ctx, wireReq)
	if err != nil {
		return "", err
	}

	var reply kadmin.Reply
	if err := reply.Unmarshal(wireReply); err != nil {
		return "", fmt.Errorf("decode kpasswd reply: %w", err)
	}
	if reply.IsKRBError {
		if reply.ResultCode != 0 {
			return "", errors.Join(&KPasswdError{
				Code:    reply.ResultCode,
				Message: sanitizeKPasswdResult(reply.Result),
				Policy:  reply.PasswordPolicy,
			}, reply.KRBError)
		}
		return "", fmt.Errorf("kpasswd server returned KRB-ERROR: %w", reply.KRBError)
	}

	// RFC 3244 §2 / RFC 4120 §3.2.4: verify AP-REP mutual authentication using
	// the kadmin/changepw ticket session key before trusting the KRB-PRIV result.
	if err := verifyKPasswdAPRep(reply.APREP, sessionKey, auth); err != nil {
		return "", err
	}

	if err := reply.Decrypt(auth.SubKey); err != nil {
		return "", fmt.Errorf("decrypt protected kpasswd reply: %w", err)
	}
	defer clear(reply.KRBPriv.DecryptedEncPart.UserData)

	if reply.ResultCode != client.KRB5_KPASSWD_SUCCESS {
		return "", &KPasswdError{
			Code:    reply.ResultCode,
			Message: sanitizeKPasswdResult(reply.Result),
			Policy:  reply.PasswordPolicy,
		}
	}
	return serverHost, nil
}

func buildKPasswdRequest(
	cname types.PrincipalName,
	realm string,
	newPassword []byte,
	ticket messages.Ticket,
	sessionKey types.EncryptionKey,
) (kadmin.Request, types.Authenticator, error) {
	// RFC 3244 §2: omit targname and targrealm for self-service password change.
	// Populating targname/targrealm causes Active Directory to treat the request
	// as an administrative SetPassword (requiring User-Force-Change-Password
	// instead of SELF User-Change-Password), returning KRB5_KPASSWD_ACCESSDENIED.
	chgpasswd := kadmin.ChangePasswdData{
		NewPasswd: bytes.Clone(newPassword),
	}
	defer clear(chgpasswd.NewPasswd)

	chpwdb, err := chgpasswd.Marshal()
	if err != nil {
		return kadmin.Request{}, types.Authenticator{}, fmt.Errorf("marshal kpasswd payload: %w", err)
	}
	defer clear(chpwdb)

	auth, err := types.NewAuthenticator(realm, cname)
	if err != nil {
		return kadmin.Request{}, types.Authenticator{}, fmt.Errorf("create kpasswd authenticator: %w", err)
	}
	et, err := crypto.GetEtype(sessionKey.KeyType)
	if err != nil {
		return kadmin.Request{}, types.Authenticator{}, fmt.Errorf("resolve kpasswd subkey enctype: %w", err)
	}
	if subkeyErr := auth.GenerateSeqNumberAndSubKey(et.GetETypeID(), et.GetKeyByteSize()); subkeyErr != nil {
		return kadmin.Request{}, types.Authenticator{}, fmt.Errorf("generate kpasswd subkey: %w", subkeyErr)
	}

	apReq, err := messages.NewAPReq(ticket, sessionKey, auth)
	if err != nil {
		clear(auth.SubKey.KeyValue)
		return kadmin.Request{}, types.Authenticator{}, fmt.Errorf("build kpasswd AP-REQ: %w", err)
	}

	part := messages.EncKrbPrivPart{
		UserData:       chpwdb,
		Timestamp:      auth.CTime,
		Usec:           auth.Cusec,
		SequenceNumber: auth.SeqNumber,
	}
	kpriv := messages.NewKRBPriv(part)
	if err := kpriv.EncryptEncPart(auth.SubKey); err != nil {
		clear(auth.SubKey.KeyValue)
		return kadmin.Request{}, types.Authenticator{}, fmt.Errorf("encrypt kpasswd KRB-PRIV: %w", err)
	}
	return kadmin.Request{APREQ: apReq, KRBPriv: kpriv}, auth, nil
}

func verifyKPasswdAPRep(apRep messages.APRep, sessionKey types.EncryptionKey, auth types.Authenticator) error {
	plain, err := crypto.DecryptEncPart(apRep.EncPart, sessionKey, keyusage.AP_REP_ENCPART)
	if err != nil {
		return fmt.Errorf("verify kpasswd AP-REP mutual authentication: %w", err)
	}
	defer clear(plain)

	var encPart messages.EncAPRepPart
	if err := encPart.Unmarshal(plain); err != nil {
		return fmt.Errorf("decode kpasswd EncAPRepPart: %w", err)
	}
	defer clear(encPart.Subkey.KeyValue)

	if !encPart.CTime.UTC().Truncate(time.Second).Equal(auth.CTime.UTC().Truncate(time.Second)) || encPart.Cusec != auth.Cusec {
		return errors.New("kpasswd AP-REP timestamp does not match authenticator (mutual authentication failed)")
	}
	return nil
}

func sanitizeKPasswdResult(raw string) string {
	trimmed := strings.TrimSpace(strings.TrimRight(raw, "\x00"))
	if len(trimmed) > maxSanitizedResultLen {
		trimmed = trimmed[:maxSanitizedResultLen]
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

type etypeInfoHint struct {
	etypeID   int32
	salt      string
	saltSet   bool
	s2kParams []byte
}

type etypeCapturingTransport struct {
	inner *recordedTransport
	mu    sync.Mutex
	hints []etypeInfoHint
}

func (t *etypeCapturingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	resp, err := t.inner.RoundTrip(request)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if readErr != nil {
		return resp, fmt.Errorf("read KDC proxy response body: %w", readErr)
	}
	t.inspectProxyResponse(body)
	return resp, nil
}

func (t *etypeCapturingTransport) inspectProxyResponse(body []byte) {
	var envelope types.KDCProxyMessage
	if err := envelope.Unmarshal(body); err != nil || len(envelope.KerbMessage) <= 4 {
		return
	}
	// Strip the 4-byte RFC 4120 TCP length prefix inside the KKDCP envelope.
	msg := envelope.KerbMessage[4:]
	if len(msg) == 0 {
		return
	}
	switch msg[0] {
	case 0x7e: // KRB-ERROR
		var kerr messages.KRBError
		if kerr.Unmarshal(msg) == nil && kerr.ErrorCode == errorcode.KDC_ERR_PREAUTH_REQUIRED {
			var pas types.PADataSequence
			if pas.Unmarshal(kerr.EData) == nil {
				t.recordPAData(pas)
			}
		}
	case 0x6b: // AS-REP
		var rep messages.ASRep
		if rep.Unmarshal(msg) == nil {
			t.recordPAData(rep.PAData)
		}
	}
}

func (t *etypeCapturingTransport) recordPAData(pas types.PADataSequence) {
	var collected []etypeInfoHint
	for _, pa := range pas {
		switch pa.PADataType {
		case patype.PA_ETYPE_INFO2:
			var info2 types.ETypeInfo2
			if info2.Unmarshal(pa.PADataValue) != nil {
				continue
			}
			for _, entry := range info2 {
				collected = append(collected, etypeInfoHint{
					etypeID:   entry.EType,
					salt:      entry.Salt,
					saltSet:   entry.Salt != "",
					s2kParams: bytes.Clone(entry.S2KParams),
				})
			}
		case patype.PA_ETYPE_INFO:
			if len(collected) > 0 {
				continue
			}
			var info types.ETypeInfo
			if info.Unmarshal(pa.PADataValue) != nil {
				continue
			}
			for _, entry := range info {
				collected = append(collected, etypeInfoHint{
					etypeID: entry.EType,
					salt:    string(entry.Salt),
					saltSet: len(entry.Salt) > 0,
				})
			}
		}
	}
	if len(collected) == 0 {
		return
	}
	t.mu.Lock()
	t.hints = collected
	t.mu.Unlock()
}

func (t *etypeCapturingTransport) capturedHints() []etypeInfoHint {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.hints)
}

func verifyNewPasswordAndDeriveKeys(
	ctx context.Context,
	req PasswordChangeRequest,
) ([]types.EncryptionKey, uint32, string, error) {
	recorded := &recordedTransport{KDCTransport: req.Transport}
	recorded.SetContext(ctx)
	defer recorded.ClearContext()

	capture := &etypeCapturingTransport{inner: recorded}
	pw := bytes.Clone(req.NewPassword)
	defer clear(pw)

	verifyLogin, err := client.NewWithPassword(
		req.Username, req.Realm, pw, req.Config,
		client.DisablePAReqEncPARep(true),
		client.KKDCPClient(&http.Client{Transport: capture}),
	)
	if err != nil {
		return nil, 0, "", fmt.Errorf("create verification Kerberos client: %w", err)
	}
	defer verifyLogin.Destroy()

	creds := verifyLogin.Credentials()
	asReq, err := messages.NewASReqForTGT(creds.Domain(), verifyLogin.Config(), creds.CName())
	if err != nil {
		return nil, 0, "", fmt.Errorf("build verification AS-REQ: %w", err)
	}
	asRep, err := verifyLogin.ASExchangeContext(ctx, creds.Domain(), asReq, 0)
	if err != nil {
		clear(asRep.DecryptedEncPart.Key.KeyValue)
		if recorded.Cause() == nil {
			return nil, 0, "", errors.Join(ErrAuthentication, err)
		}
		return nil, 0, "", transportError(err, recorded)
	}
	defer clear(asRep.DecryptedEncPart.Key.KeyValue)

	// Record any PA-ETYPE-INFO2 also present directly on the returned AS-REP.
	if len(asRep.PAData) > 0 {
		capture.recordPAData(asRep.PAData)
	}

	keys, primarySalt, err := deriveAESKeysFromHints(
		req.NewPassword, creds.CName(), creds.Domain(), capture.capturedHints(),
	)
	if err != nil {
		return nil, 0, "", err
	}

	// Cryptographically cross-check that our derived key matching the AS-REP's
	// enc-part enctype decrypts the KDC's AS-REP enc-part.
	if err := verifyDerivedKeyMatchesASRep(keys, asRep.EncPart); err != nil {
		for i := range keys {
			clear(keys[i].KeyValue)
		}
		return nil, 0, "", err
	}

	var kvno uint32
	if asRep.EncPart.KVNO > 0 && int64(asRep.EncPart.KVNO) <= math.MaxUint32 {
		kvno = uint32(asRep.EncPart.KVNO) // #nosec G115 -- Bounded to [1, math.MaxUint32] above.
	}
	return keys, kvno, primarySalt, nil
}

func deriveAESKeysFromHints(
	password []byte,
	cname types.PrincipalName,
	realm string,
	hints []etypeInfoHint,
) ([]types.EncryptionKey, string, error) {
	targetETypes := []int32{
		etypeid.AES256_CTS_HMAC_SHA1_96,
		etypeid.AES128_CTS_HMAC_SHA1_96,
	}
	fallbackSalt := selectFallbackAESSalt(hints, cname.GetSalt(realm))

	keys := make([]types.EncryptionKey, 0, len(targetETypes))
	primarySalt := fallbackSalt
	for _, etypeID := range targetETypes {
		key, salt, err := deriveOneAESKey(password, etypeID, fallbackSalt, hints)
		if err != nil {
			clearKeys(keys)
			return nil, "", err
		}
		if etypeID == etypeid.AES256_CTS_HMAC_SHA1_96 {
			primarySalt = salt
		}
		keys = append(keys, key)
	}
	return keys, primarySalt, nil
}

func selectFallbackAESSalt(hints []etypeInfoHint, defaultSalt string) string {
	for _, h := range hints {
		if (h.etypeID == etypeid.AES256_CTS_HMAC_SHA1_96 || h.etypeID == etypeid.AES128_CTS_HMAC_SHA1_96) && h.saltSet {
			return h.salt
		}
	}
	return defaultSalt
}

func deriveOneAESKey(
	password []byte,
	etypeID int32,
	fallbackSalt string,
	hints []etypeInfoHint,
) (types.EncryptionKey, string, error) {
	et, err := crypto.GetEtype(etypeID)
	if err != nil {
		return types.EncryptionKey{}, "", fmt.Errorf("resolve AES enctype %d: %w", etypeID, err)
	}
	salt := fallbackSalt
	s2k := et.GetDefaultStringToKeyParams()
	for _, h := range hints {
		if h.etypeID != etypeID {
			continue
		}
		if h.saltSet {
			salt = h.salt
		}
		if len(h.s2kParams) == s2kParamBytes {
			s2k = hex.EncodeToString(h.s2kParams)
		}
		break
	}
	rawKey, err := et.StringToKey(password, salt, s2k)
	if err != nil {
		return types.EncryptionKey{}, "", fmt.Errorf("derive AES key (etype %d): %w", etypeID, err)
	}
	return types.EncryptionKey{KeyType: etypeID, KeyValue: rawKey}, salt, nil
}

func verifyDerivedKeyMatchesASRep(keys []types.EncryptionKey, encPart types.EncryptedData) error {
	for _, k := range keys {
		if k.KeyType != encPart.EType {
			continue
		}
		plain, err := crypto.DecryptEncPart(encPart, k, keyusage.AS_REP_ENCPART)
		if err != nil {
			return fmt.Errorf("derived key (etype %d) does not match KDC AS-REP key: %w", k.KeyType, err)
		}
		clear(plain)
		return nil
	}
	return fmt.Errorf("KDC AS-REP used unsupported enctype %d", encPart.EType)
}

func clearKeys(keys []types.EncryptionKey) {
	for i := range keys {
		clear(keys[i].KeyValue)
		keys[i].KeyValue = nil
	}
}

// cloneKeytabForExchange creates an isolated deep copy of src because
// gokrb5's Client.Destroy clears the keytab attached to its Credentials.
func cloneKeytabForExchange(src *keytab.Keytab) *keytab.Keytab {
	dst := keytab.New()
	if src == nil {
		return dst
	}
	dst.Entries = make([]keytab.Entry, len(src.Entries))
	for i, e := range src.Entries {
		e.Principal.Components = slices.Clone(e.Principal.Components)
		e.Key.KeyValue = slices.Clone(e.Key.KeyValue)
		dst.Entries[i] = e
	}
	return dst
}
