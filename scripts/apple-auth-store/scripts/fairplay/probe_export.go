package recovery

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
)

func localCorePyOracle(sinf []byte, mk [16]byte) bool {
	findAtom := func(data []byte, want string) []byte {
		var walk func(b []byte) []byte
		walk = func(b []byte) []byte {
			for pos := 0; pos+8 <= len(b); {
				sz := int(uint32(b[pos])<<24 | uint32(b[pos+1])<<16 | uint32(b[pos+2])<<8 | uint32(b[pos+3]))
				if sz < 8 || pos+sz > len(b) {
					return nil
				}
				tag := string(b[pos+4 : pos+8])
				body := b[pos+8 : pos+sz]
				if tag == want {
					return body
				}
				if tag == "sinf" || tag == "schi" || tag == "righ" {
					if r := walk(body); r != nil {
						return r
					}
				}
				pos += sz
			}
			return nil
		}
		return walk(data)
	}
	nameRaw := findAtom(sinf, "name")
	if idx := bytes.IndexByte(nameRaw, 0); idx >= 0 {
		nameRaw = nameRaw[:idx]
	}
	iviv := findAtom(sinf, "iviv")
	priv := findAtom(sinf, "priv")
	if len(priv) == 440 {
		priv = priv[:432]
	}
	iv := md5.Sum(append(append([]byte(nil), nameRaw...), iviv...))
	blk, err := aes.NewCipher(mk[:])
	if err != nil {
		return false
	}
	clearBuf := make([]byte, len(priv))
	cipher.NewCBCDecrypter(blk, iv[:]).CryptBlocks(clearBuf, priv)
	return len(clearBuf) >= 48 &&
		string(clearBuf[0:4]) == "itun" &&
		string(clearBuf[20:24]) == "key " &&
		string(clearBuf[44:48]) == "iviv"
}

// ProbeArm64eSIDB recovers the 16-byte FairPlay credential (modelKey ^ 0x30)
// from an arm64e-generated SC Info.sidb using the known 6-byte hardware MAC
// and any matching .sinf from the same Apple ID, writing it with 0600 mode.
func ProbeArm64eSIDB(sinfPath, sidbPath, credOut string, hw []byte) error {
	sinf, err := os.ReadFile(sinfPath)
	if err != nil {
		return err
	}
	sidb, err := os.ReadFile(sidbPath)
	if err != nil {
		return err
	}
	user, keyID, err := enrollmentSINFSelector(sinf)
	if err != nil {
		return err
	}
	fmt.Printf("SINF selector: %08x:%08x\n", user, keyID)

	regs, digest, iters, layout, err := deriveCurrentSelectionRegistryCandidatesWithEvidence(
		map[string][]byte{"SC Info.sidb": sidb}, hw,
	)
	if err != nil {
		return fmt.Errorf("decode-sidb err: %w", err)
	}
	fmt.Printf("decode-sidb OK: regs=%d iters=%d digest=%s root=%d records=%d\n",
		len(regs), iters, digest[:8], layout.RootCursor, layout.RegistryRecords)

	type digestSpec struct {
		name string
		fn   func([]byte, uint32, uint32) ([20]byte, error)
	}
	digests := []digestSpec{
		{"current", accountClassDigest},
		{"legacy", legacyAccountDigest},
	}

	found := false
	for _, ds := range digests {
		for _, kid := range []uint32{1, 2} {
			d, err := ds.fn(hw, user, kid)
			if err != nil {
				continue
			}
			ck, err := accountClassKeyFromDigest(d)
			if err != nil {
				continue
			}
			blk, _ := aes.NewCipher(ck[:])
			for ri, rec := range regs[0].Registry.Records {
				for win := 0; win <= rec.TailAvailable; win++ {
					valu, err := deriveClassValuWindow(rec, win)
					if err != nil {
						continue
					}
					var mk [16]byte
					blk.Decrypt(mk[:], valu[:])
					if localCorePyOracle(sinf, mk) {
						mkHash := sha256.Sum256(mk[:])
						var cred [16]byte
						for j := 0; j < 16; j++ {
							cred[j] = mk[j] ^ 0x30
						}
						crHash := sha256.Sum256(cred[:])
						if err := os.WriteFile(credOut, cred[:], 0o600); err != nil {
							return err
						}
						fmt.Printf("PASS! selector=%08x:%08x ds=%s kid=%d rec=%d win=%d mk_sha8=%s cred_sha8=%s\n",
							user, kid, ds.name, kid, ri, win,
							hex.EncodeToString(mkHash[:4]),
							hex.EncodeToString(crHash[:4]))
						found = true
						break
					}
				}
				if found {
					break
				}
			}
		}
	}
	if !found {
		return fmt.Errorf("0 hits from arm64e SC Info.sidb (records=%d)", len(regs[0].Registry.Records))
	}
	return nil
}
