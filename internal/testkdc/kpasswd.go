package testkdc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"

	"github.com/otuschhoff/adkit/internal/kdc"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/iana/msgtype"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/kadmin"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	kpasswdHeaderBytes = 6
	kpasswdVersionSet  = 0xff80
	kpasswdVersionRep  = 1
)

// KPasswdFault configures fault injection for synthetic RFC 3244 kpasswd tests.
type KPasswdFault struct {
	TamperAPRepTime bool
	BadAPRepKey     bool
	RejectCode      uint16
	RejectMessage   string
	RejectPolicy    *kadmin.PasswordPolicy
	ReturnKRBError  bool
	DropAfterRead   bool
}

// RealmDirectory is a stateful, offline synthetic KDC + RFC 3244 kpasswd
// fixture for unit and conformity testing. Not a production KDC service.
type RealmDirectory struct {
	mu                sync.Mutex
	Realm             string
	Principal         string
	Salt              string
	KVNO              uint32
	Password          []byte
	RequirePreAuth    bool
	OmitASRepKVNO     bool
	PasswordExpired   bool
	KRBTGTKey         types.EncryptionKey
	KPasswdServiceKey types.EncryptionKey
	ServiceKey        types.EncryptionKey
	Fault             KPasswdFault
	DialHook          func(ctx context.Context, network, addr string) error

	KDCRequests     atomic.Int32
	KPasswdRequests atomic.Int32
	DialedAddrs     []string
	workers         sync.WaitGroup
}

// NewRealmDirectory creates a stateful synthetic KDC + kpasswd fixture for
// principal@realm initialized with password, salt, and kvno.
func NewRealmDirectory(realm, principal, password, salt string, kvno uint32) *RealmDirectory {
	realm = strings.ToUpper(strings.TrimSpace(realm))
	if kvno == 0 {
		kvno = 1
	}
	return &RealmDirectory{
		Realm:             realm,
		Principal:         principal,
		Salt:              salt,
		KVNO:              kvno,
		Password:          []byte(password),
		RequirePreAuth:    true,
		KRBTGTKey:         types.EncryptionKey{KeyType: etypeid.AES256_CTS_HMAC_SHA1_96, KeyValue: bytes.Repeat([]byte{0x31}, 32)},
		KPasswdServiceKey: types.EncryptionKey{KeyType: etypeid.AES256_CTS_HMAC_SHA1_96, KeyValue: bytes.Repeat([]byte{0x32}, 32)},
		ServiceKey:        types.EncryptionKey{KeyType: etypeid.AES256_CTS_HMAC_SHA1_96, KeyValue: bytes.Repeat([]byte{0x33}, 32)},
	}
}

// Wait drains all synthetic connection goroutines.
func (d *RealmDirectory) Wait() {
	d.workers.Wait()
}

// Snapshot returns the current password, KVNO, and salt under lock.
func (d *RealmDirectory) Snapshot() ([]byte, uint32, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return bytes.Clone(d.Password), d.KVNO, d.Salt
}

// Dialed returns a copy of all dialed addresses in order.
func (d *RealmDirectory) Dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, len(d.DialedAddrs))
	copy(out, d.DialedAddrs)
	return out
}

// Keytab builds a keytab containing the current AES256 and AES128 keys for the
// directory's principal (and any extra SPNs) at the current KVNO and timestamp.
func (d *RealmDirectory) Keytab(ts time.Time, extraSPNs ...string) (*keytab.Keytab, error) {
	d.mu.Lock()
	pw := bytes.Clone(d.Password)
	kvno := d.KVNO
	salt := d.effectiveSaltLocked()
	realm := d.Realm
	principal := d.Principal
	d.mu.Unlock()
	defer clear(pw)

	kt := keytab.New()
	targets := append([]string{principal}, extraSPNs...)
	for _, etypeID := range []int32{etypeid.AES256_CTS_HMAC_SHA1_96, etypeid.AES128_CTS_HMAC_SHA1_96} {
		et, err := crypto.GetEtype(etypeID)
		if err != nil {
			return nil, fmt.Errorf("testkdc etype %d: %w", etypeID, err)
		}
		raw, err := et.StringToKey(pw, salt, et.GetDefaultStringToKeyParams())
		if err != nil {
			return nil, fmt.Errorf("testkdc s2k %d: %w", etypeID, err)
		}
		key := types.EncryptionKey{KeyType: etypeID, KeyValue: raw}
		for _, target := range targets {
			p, _ := types.ParseSPNString(target)
			if err := kt.AddKey(keytab.Principal{Realm: realm, Components: p.NameString, NameType: p.NameType}, kvno, key, ts); err != nil {
				return nil, fmt.Errorf("testkdc add key: %w", err)
			}
		}
		clear(raw)
	}
	return kt, nil
}

// ServiceTicket issues a synthetic service ticket for spn encrypted under the
// principal's current AES256 key and current KVNO (simulating an AD service
// account receiving an inbound Kerberos service ticket).
func (d *RealmDirectory) ServiceTicket(clientName, spn string) (messages.Ticket, types.EncryptionKey, error) {
	d.mu.Lock()
	key, err := d.deriveKeyLocked(etypeid.AES256_CTS_HMAC_SHA1_96)
	kvno := int(d.KVNO)
	realm := d.Realm
	d.mu.Unlock()
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, err
	}
	defer clear(key.KeyValue)

	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, clientName)
	sname, _ := types.ParseSPNString(spn)
	now := time.Now().UTC()
	ticket, sessionKey, err := messages.NewTicketWithKey(
		cname, realm, sname, realm, types.NewKrbFlags(), key, kvno, now, now, now.Add(time.Hour), now.Add(2*time.Hour),
	)
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, fmt.Errorf("testkdc service ticket: %w", err)
	}
	return ticket, sessionKey, nil
}

// DialContext serves KDC traffic (port != 464) and RFC 3244 kpasswd traffic
// (port == 464) over an in-memory net.Pipe.
func (d *RealmDirectory) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("testkdc dial canceled: %w", err)
	}
	d.mu.Lock()
	d.DialedAddrs = append(d.DialedAddrs, addr)
	hook := d.DialHook
	d.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, network, addr); err != nil {
			return nil, err
		}
	}

	_, port, _ := net.SplitHostPort(addr)
	clientConn, peerConn := net.Pipe()
	d.workers.Add(1)
	go func() {
		defer d.workers.Done()
		defer func() { _ = peerConn.Close() }()
		if port == kdc.KPasswdPort {
			d.serveKPasswd(peerConn)
			return
		}
		d.serveKDC(network, peerConn)
	}()
	return clientConn, nil
}

func (d *RealmDirectory) serveKDC(network string, peer net.Conn) {
	var (
		req []byte
		err error
	)
	if network == "tcp" {
		req, err = kdc.ReadFrame(bufio.NewReader(peer))
	} else {
		buf := make([]byte, kdc.MaxFrame)
		var n int
		n, err = peer.Read(buf)
		req = buf[:n]
	}
	if err != nil {
		return
	}
	d.KDCRequests.Add(1)
	reply, err := d.handleKDC(req)
	if err != nil {
		return
	}
	if network == "tcp" {
		_ = kdc.WriteFrame(peer, reply)
	} else {
		_, _ = peer.Write(reply)
	}
}

func (d *RealmDirectory) handleKDC(body []byte) ([]byte, error) {
	if len(body) == 0 {
		return nil, errors.New("empty KDC request")
	}
	if body[0] == 0x6a {
		return d.handleASReq(body)
	}
	d.mu.Lock()
	krbtgtKey := d.KRBTGTKey
	d.mu.Unlock()
	return Reply(body, krbtgtKey, krbtgtKey, time.Hour)
}

func (d *RealmDirectory) handleASReq(body []byte) ([]byte, error) {
	var req messages.ASReq
	if err := req.Unmarshal(body); err != nil {
		return nil, fmt.Errorf("testkdc unmarshal AS-REQ: %w", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if !strings.EqualFold(req.ReqBody.Realm, d.Realm) {
		return marshalKRBError(req.ReqBody.SName, d.Realm, errorcode.KDC_ERR_WRONG_REALM, "wrong realm", nil)
	}
	if !strings.EqualFold(req.ReqBody.CName.PrincipalNameString(), d.Principal) {
		return marshalKRBError(req.ReqBody.SName, d.Realm, errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN, "unknown client", nil)
	}

	etypeID := pickEType(req.ReqBody.EType)
	clientKey, err := d.deriveKeyLocked(etypeID)
	if err != nil {
		return nil, err
	}
	defer clear(clientKey.KeyValue)

	if d.RequirePreAuth {
		paResp, ok, paErr := d.verifyPreAuthLocked(req, clientKey)
		if paErr != nil {
			return nil, paErr
		}
		if !ok {
			return paResp, nil
		}
	}

	isChgPasswd := len(req.ReqBody.SName.NameString) >= 2 &&
		strings.EqualFold(req.ReqBody.SName.NameString[0], "kadmin") &&
		strings.EqualFold(req.ReqBody.SName.NameString[1], "changepw")
	if d.PasswordExpired && !isChgPasswd {
		return marshalKRBError(req.ReqBody.SName, d.Realm, errorcode.KDC_ERR_KEY_EXPIRED, "password expired", nil)
	}

	targetKey := d.KRBTGTKey
	if isChgPasswd {
		targetKey = d.KPasswdServiceKey
	}

	now := time.Now().UTC()
	end, renew := now.Add(time.Hour), now.Add(2*time.Hour)
	ticketFlags := types.NewKrbFlags()
	ticket, sessionKey, err := messages.NewTicketWithKey(
		req.ReqBody.CName, d.Realm, req.ReqBody.SName, d.Realm,
		ticketFlags, targetKey, 1, now, now, end, renew,
	)
	if err != nil {
		return nil, fmt.Errorf("testkdc build ticket: %w", err)
	}
	part := messages.EncKDCRepPart{
		Key: sessionKey, Nonce: req.ReqBody.Nonce, Flags: ticketFlags,
		AuthTime: now, StartTime: now, EndTime: end, RenewTill: renew,
		SRealm: d.Realm, SName: req.ReqBody.SName,
	}
	encodedPart, err := part.Marshal()
	if err != nil {
		return nil, fmt.Errorf("testkdc marshal EncKDCRepPart: %w", err)
	}
	asRepKVNO := int(d.KVNO)
	if d.OmitASRepKVNO {
		asRepKVNO = 0
	}
	encPart, err := crypto.GetEncryptedData(encodedPart, clientKey, keyusage.AS_REP_ENCPART, asRepKVNO)
	if err != nil {
		return nil, fmt.Errorf("testkdc encrypt AS-REP: %w", err)
	}
	paData, err := d.etypeInfo2PADataLocked()
	if err != nil {
		return nil, err
	}
	rep := messages.ASRep{
		KDCRepFields: messages.KDCRepFields{
			PVNO:    5,
			MsgType: msgtype.KRB_AS_REP,
			PAData:  paData,
			CName:   req.ReqBody.CName,
			CRealm:  d.Realm,
			Ticket:  ticket,
			EncPart: encPart,
		},
	}
	out, err := rep.Marshal()
	if err != nil {
		return nil, fmt.Errorf("testkdc marshal AS-REP: %w", err)
	}
	return out, nil
}

func (d *RealmDirectory) verifyPreAuthLocked(req messages.ASReq, clientKey types.EncryptionKey) ([]byte, bool, error) {
	var encTS []byte
	for _, pa := range req.PAData {
		if pa.PADataType == patype.PA_ENC_TIMESTAMP {
			encTS = pa.PADataValue
			break
		}
	}
	if len(encTS) == 0 {
		paData, err := d.etypeInfo2PADataLocked()
		if err != nil {
			return nil, false, err
		}
		edata, err := asn1.Marshal(paData)
		if err != nil {
			return nil, false, fmt.Errorf("testkdc marshal preauth edata: %w", err)
		}
		resp, err := marshalKRBError(req.ReqBody.SName, d.Realm, errorcode.KDC_ERR_PREAUTH_REQUIRED, "preauth required", edata)
		return resp, false, err
	}
	var ed types.EncryptedData
	if err := ed.Unmarshal(encTS); err != nil {
		resp, err2 := marshalKRBError(req.ReqBody.SName, d.Realm, errorcode.KDC_ERR_PREAUTH_FAILED, "bad preauth", nil)
		return resp, false, err2
	}
	keyForTS := clientKey
	if ed.EType != clientKey.KeyType {
		var err error
		keyForTS, err = d.deriveKeyLocked(ed.EType)
		if err != nil {
			resp, err2 := marshalKRBError(req.ReqBody.SName, d.Realm, errorcode.KDC_ERR_PREAUTH_FAILED, "unsupported preauth etype", nil)
			return resp, false, err2
		}
		defer clear(keyForTS.KeyValue)
	}
	plain, err := crypto.DecryptEncPart(ed, keyForTS, keyusage.AS_REQ_PA_ENC_TIMESTAMP)
	if err != nil {
		resp, err2 := marshalKRBError(req.ReqBody.SName, d.Realm, errorcode.KDC_ERR_PREAUTH_FAILED, "preauth decrypt failed", nil)
		return resp, false, err2
	}
	clear(plain)
	return nil, true, nil
}

func (d *RealmDirectory) serveKPasswd(peer net.Conn) {
	reqBytes, err := kdc.ReadFrame(bufio.NewReader(peer))
	if err != nil {
		return
	}
	d.KPasswdRequests.Add(1)
	d.mu.Lock()
	fault := d.Fault
	d.mu.Unlock()
	if fault.DropAfterRead {
		return
	}
	reply, err := d.handleKPasswd(reqBytes, fault)
	if err != nil {
		return
	}
	_ = kdc.WriteFrame(peer, reply)
}

func (d *RealmDirectory) handleKPasswd(wire []byte, fault KPasswdFault) ([]byte, error) {
	if len(wire) < kpasswdHeaderBytes {
		return nil, errors.New("short kpasswd request")
	}
	msgLen := int(binary.BigEndian.Uint16(wire[0:2]))
	version := binary.BigEndian.Uint16(wire[2:4])
	apReqLen := int(binary.BigEndian.Uint16(wire[4:6]))
	if version != kpasswdVersionSet || msgLen > len(wire) || kpasswdHeaderBytes+apReqLen > msgLen {
		return nil, errors.New("malformed kpasswd header")
	}
	apReqBytes := wire[kpasswdHeaderBytes : kpasswdHeaderBytes+apReqLen]
	krbPrivBytes := wire[kpasswdHeaderBytes+apReqLen : msgLen]

	var apReq messages.APReq
	if err := apReq.Unmarshal(apReqBytes); err != nil {
		return nil, fmt.Errorf("testkdc unmarshal kpasswd AP-REQ: %w", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := apReq.Ticket.Decrypt(d.KPasswdServiceKey); err != nil {
		return nil, fmt.Errorf("testkdc decrypt kpasswd ticket: %w", err)
	}
	sessionKey := apReq.Ticket.DecryptedEncPart.Key
	if err := apReq.DecryptAuthenticator(sessionKey); err != nil {
		return nil, fmt.Errorf("testkdc decrypt kpasswd authenticator: %w", err)
	}
	var kpriv messages.KRBPriv
	if err := kpriv.Unmarshal(krbPrivBytes); err != nil {
		return nil, fmt.Errorf("testkdc unmarshal kpasswd KRB-PRIV: %w", err)
	}
	if err := kpriv.DecryptEncPart(apReq.Authenticator.SubKey); err != nil {
		return nil, fmt.Errorf("testkdc decrypt kpasswd KRB-PRIV: %w", err)
	}
	var chg kadmin.ChangePasswdData
	if _, err := asn1.Unmarshal(kpriv.DecryptedEncPart.UserData, &chg); err != nil {
		return nil, fmt.Errorf("testkdc unmarshal ChangePasswdData: %w", err)
	}

	if fault.ReturnKRBError {
		sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "kadmin/changepw")
		kerr := messages.NewKRBError(sname, d.Realm, errorcode.KRB_ERR_GENERIC, "kpasswd error")
		kerr.EData = buildKPasswdResultPayload(fault.RejectCode, fault.RejectMessage, fault.RejectPolicy)
		kerrBytes, err := kerr.Marshal()
		if err != nil {
			return nil, fmt.Errorf("testkdc marshal kpasswd KRB-ERROR: %w", err)
		}
		return frameKPasswdReply(nil, kerrBytes)
	}

	resultCode := fault.RejectCode
	if resultCode == 0 {
		clear(d.Password)
		d.Password = bytes.Clone(chg.NewPasswd)
		d.KVNO++
		d.PasswordExpired = false
	}

	apRepCTime := apReq.Authenticator.CTime
	if fault.TamperAPRepTime {
		apRepCTime = apRepCTime.Add(5 * time.Second)
	}
	encAPRep := messages.EncAPRepPart{
		CTime:          apRepCTime,
		Cusec:          apReq.Authenticator.Cusec,
		SequenceNumber: apReq.Authenticator.SeqNumber,
	}
	encAPRepBytes, err := encAPRep.Marshal()
	if err != nil {
		return nil, fmt.Errorf("testkdc marshal EncAPRepPart: %w", err)
	}
	apRepKey := sessionKey
	if fault.BadAPRepKey {
		apRepKey = types.EncryptionKey{KeyType: sessionKey.KeyType, KeyValue: bytes.Repeat([]byte{0xee}, len(sessionKey.KeyValue))}
	}
	encAPRepData, err := crypto.GetEncryptedData(encAPRepBytes, apRepKey, keyusage.AP_REP_ENCPART, 0)
	if err != nil {
		return nil, fmt.Errorf("testkdc encrypt AP-REP: %w", err)
	}
	apRep := messages.APRep{
		PVNO:    5,
		MsgType: msgtype.KRB_AP_REP,
		EncPart: encAPRepData,
	}
	apRepWire, err := apRep.Marshal()
	if err != nil {
		return nil, fmt.Errorf("testkdc marshal AP-REP: %w", err)
	}

	replyPriv := messages.NewKRBPriv(messages.EncKrbPrivPart{
		UserData:       buildKPasswdResultPayload(resultCode, fault.RejectMessage, fault.RejectPolicy),
		Timestamp:      apReq.Authenticator.CTime,
		Usec:           apReq.Authenticator.Cusec,
		SequenceNumber: apReq.Authenticator.SeqNumber,
	})
	if encErr := replyPriv.EncryptEncPart(apReq.Authenticator.SubKey); encErr != nil {
		return nil, fmt.Errorf("testkdc encrypt reply KRB-PRIV: %w", encErr)
	}
	replyPrivWire, err := replyPriv.Marshal()
	if err != nil {
		return nil, fmt.Errorf("testkdc marshal reply KRB-PRIV: %w", err)
	}
	return frameKPasswdReply(apRepWire, replyPrivWire)
}

func buildKPasswdResultPayload(code uint16, msg string, policy *kadmin.PasswordPolicy) []byte {
	out := make([]byte, 2, 2+len(msg)+30)
	binary.BigEndian.PutUint16(out[0:2], code)
	out = append(out, []byte(msg)...)
	if policy != nil {
		p := make([]byte, 30)
		binary.BigEndian.PutUint16(p[0:2], policy.Version)
		binary.BigEndian.PutUint32(p[2:6], policy.MinLength)
		binary.BigEndian.PutUint32(p[6:10], policy.History)
		binary.BigEndian.PutUint32(p[10:14], policy.Properties)
		binary.BigEndian.PutUint64(p[14:22], policy.ExpireIn)
		binary.BigEndian.PutUint64(p[22:30], policy.MinAge)
		out = append(out, p...)
	}
	return out
}

func frameKPasswdReply(apRep, payload []byte) ([]byte, error) {
	total := kpasswdHeaderBytes + len(apRep) + len(payload)
	if total > 0xffff || len(apRep) > 0xffff {
		return nil, errors.New("testkdc kpasswd reply too large")
	}
	out := make([]byte, total)
	binary.BigEndian.PutUint16(out[0:2], uint16(total)) // #nosec G115 -- Bounded <= 0xffff above.
	binary.BigEndian.PutUint16(out[2:4], kpasswdVersionRep)
	binary.BigEndian.PutUint16(out[4:6], uint16(len(apRep))) // #nosec G115 -- Bounded <= 0xffff above.
	copy(out[kpasswdHeaderBytes:], apRep)
	copy(out[kpasswdHeaderBytes+len(apRep):], payload)
	return out, nil
}

func (d *RealmDirectory) effectiveSaltLocked() string {
	if d.Salt != "" {
		return d.Salt
	}
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, d.Principal)
	return cname.GetSalt(d.Realm)
}

func (d *RealmDirectory) deriveKeyLocked(etypeID int32) (types.EncryptionKey, error) {
	et, err := crypto.GetEtype(etypeID)
	if err != nil {
		return types.EncryptionKey{}, fmt.Errorf("testkdc etype %d: %w", etypeID, err)
	}
	raw, err := et.StringToKey(d.Password, d.effectiveSaltLocked(), et.GetDefaultStringToKeyParams())
	if err != nil {
		return types.EncryptionKey{}, fmt.Errorf("testkdc derive key: %w", err)
	}
	return types.EncryptionKey{KeyType: etypeID, KeyValue: raw}, nil
}

func (d *RealmDirectory) etypeInfo2PADataLocked() (types.PADataSequence, error) {
	salt := d.effectiveSaltLocked()
	info2 := types.ETypeInfo2{
		{EType: etypeid.AES256_CTS_HMAC_SHA1_96, Salt: salt},
		{EType: etypeid.AES128_CTS_HMAC_SHA1_96, Salt: salt},
	}
	raw, err := asn1.Marshal(info2)
	if err != nil {
		return nil, fmt.Errorf("testkdc marshal ETYPE-INFO2: %w", err)
	}
	return types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: raw}}, nil
}

func pickEType(requested []int32) int32 {
	for _, id := range requested {
		if id == etypeid.AES256_CTS_HMAC_SHA1_96 || id == etypeid.AES128_CTS_HMAC_SHA1_96 {
			return id
		}
	}
	return etypeid.AES256_CTS_HMAC_SHA1_96
}

func marshalKRBError(sname types.PrincipalName, realm string, code int32, text string, edata []byte) ([]byte, error) {
	kerr := messages.NewKRBError(sname, realm, code, text)
	kerr.EData = edata
	out, err := kerr.Marshal()
	if err != nil {
		return nil, fmt.Errorf("testkdc marshal KRB-ERROR: %w", err)
	}
	return out, nil
}
