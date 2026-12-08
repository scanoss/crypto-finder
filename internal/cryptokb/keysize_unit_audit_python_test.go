// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package cryptokb_test

// auditedPythonKeySizeRoles classifies every python keySize role; see
// auditedKeySizeRoles for the key format and the units.
var auditedPythonKeySizeRoles = map[string]keySizeUnit{
	// library argon2-cffi: hash_len is bytes.
	"python|argon2.PasswordHasher.<init>|3":     unitBytes,
	"python|argon2.PasswordHasher|3":            unitBytes,
	"python|argon2.low_level.hash_secret_raw|5": unitBytes,
	"python|argon2.low_level.hash_secret|5":     unitBytes,
	// library bcrypt: desired_key_bytes says its unit.
	"python|bcrypt.kdf|2": unitBytes,
	// library certbot: key_size and bits are bits.
	"python|certbot.crypto_util.generate_key|0":  unitBits,
	"python|certbot.crypto_util.init_save_key|0": unitBits,
	"python|certbot.crypto_util.make_key|0":      unitBits,
	// library m2crypto
	"python|M2Crypto.BIO.CipherStream.set_cipher|1": unitMaterial,
	// library paramiko: generate(bits=...) is bits.
	"python|paramiko.DSSKey.generate|0":            unitBits,
	"python|paramiko.ECDSAKey.generate|2":          unitBits,
	"python|paramiko.RSAKey.generate|0":            unitBits,
	"python|paramiko.dsskey.DSSKey.generate|0":     unitBits,
	"python|paramiko.ecdsakey.ECDSAKey.generate|2": unitBits,
	"python|paramiko.rsakey.RSAKey.generate|0":     unitBits,
	// library pyca-cryptography: key_size is bits; KDF length is bytes; ec curve is a curve object.
	"python|cryptography.hazmat.primitives.asymmetric.dh.generate_parameters|1":     unitBits,
	"python|cryptography.hazmat.primitives.asymmetric.dsa.generate_parameters|0":    unitBits,
	"python|cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key|0":   unitBits,
	"python|cryptography.hazmat.primitives.asymmetric.ec.generate_private_key|0":    unitCurve,
	"python|cryptography.hazmat.primitives.asymmetric.rsa.RSAPrivateKey.generate|1": unitBits,
	"python|cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key|1":   unitBits,
	"python|cryptography.hazmat.primitives.kdf.concatkdf.ConcatKDFHash.<init>|1":    unitBytes,
	"python|cryptography.hazmat.primitives.kdf.hkdf.HKDF.<init>|1":                  unitBytes,
	"python|cryptography.hazmat.primitives.kdf.hkdf.HKDFExpand.<init>|1":            unitBytes,
	"python|cryptography.hazmat.primitives.kdf.pbkdf2.PBKDF2HMAC.<init>|1":          unitBytes,
	"python|cryptography.hazmat.primitives.kdf.scrypt.Scrypt.<init>|1":              unitBytes,
	"python|cryptography.hazmat.primitives.kdf.x963kdf.X963KDF.<init>|1":            unitBytes,
	// library pycryptodome: RSA/DSA/ElGamal.generate take bits; KDF dkLen/key_len are bytes; cipher new() reads the key itself.
	"python|Crypto.Cipher.AES.new|0":             unitMaterial,
	"python|Crypto.Cipher.ARC2.new|0":            unitMaterial,
	"python|Crypto.Cipher.ARC4.new|0":            unitMaterial,
	"python|Crypto.Cipher.Blowfish.new|0":        unitMaterial,
	"python|Crypto.Cipher.CAST.new|0":            unitMaterial,
	"python|Crypto.Cipher.DES.new|0":             unitMaterial,
	"python|Crypto.Cipher.DES3.new|0":            unitMaterial,
	"python|Crypto.Cipher.Salsa20.new|0":         unitMaterial,
	"python|Crypto.Protocol.KDF.HKDF.<init>|1":   unitBytes,
	"python|Crypto.Protocol.KDF.HKDF|1":          unitBytes,
	"python|Crypto.Protocol.KDF.PBKDF1.<init>|2": unitBytes,
	"python|Crypto.Protocol.KDF.PBKDF1|2":        unitBytes,
	"python|Crypto.Protocol.KDF.PBKDF2.<init>|2": unitBytes,
	"python|Crypto.Protocol.KDF.PBKDF2|2":        unitBytes,
	"python|Crypto.Protocol.KDF.scrypt|2":        unitBytes,
	"python|Crypto.PublicKey.DSA.generate|0":     unitBits,
	"python|Crypto.PublicKey.ElGamal.generate|0": unitBits,
	"python|Crypto.PublicKey.RSA.generate|0":     unitBits,
	// library pycryptodomex: Same as pycryptodome.
	"python|Cryptodome.Cipher.AES.new|0":             unitMaterial,
	"python|Cryptodome.Cipher.ARC2.new|0":            unitMaterial,
	"python|Cryptodome.Cipher.ARC4.new|0":            unitMaterial,
	"python|Cryptodome.Cipher.Blowfish.new|0":        unitMaterial,
	"python|Cryptodome.Cipher.CAST.new|0":            unitMaterial,
	"python|Cryptodome.Cipher.DES.new|0":             unitMaterial,
	"python|Cryptodome.Cipher.DES3.new|0":            unitMaterial,
	"python|Cryptodome.Cipher.Salsa20.new|0":         unitMaterial,
	"python|Cryptodome.Protocol.KDF.HKDF.<init>|1":   unitBytes,
	"python|Cryptodome.Protocol.KDF.HKDF|1":          unitBytes,
	"python|Cryptodome.Protocol.KDF.PBKDF1.<init>|2": unitBytes,
	"python|Cryptodome.Protocol.KDF.PBKDF1|2":        unitBytes,
	"python|Cryptodome.Protocol.KDF.PBKDF2.<init>|2": unitBytes,
	"python|Cryptodome.Protocol.KDF.PBKDF2|2":        unitBytes,
	"python|Cryptodome.Protocol.KDF.scrypt|2":        unitBytes,
	"python|Cryptodome.PublicKey.DSA.generate|0":     unitBits,
	"python|Cryptodome.PublicKey.ElGamal.generate|0": unitBits,
	"python|Cryptodome.PublicKey.RSA.generate|0":     unitBits,
	// library pykmip: KMIP Cryptographic Length is in bits.
	"python|kmip.pie.client.ProxyKmipClient.create_key_pair|1": unitBits,
	"python|kmip.pie.client.ProxyKmipClient.create|1":          unitBits,
	"python|kmip.pie.objects.PrivateKey.<init>|1":              unitBits,
	"python|kmip.pie.objects.PrivateKey|1":                     unitBits,
	"python|kmip.pie.objects.PublicKey.<init>|1":               unitBits,
	"python|kmip.pie.objects.PublicKey|1":                      unitBits,
	"python|kmip.pie.objects.SplitKey.<init>|1":                unitBits,
	"python|kmip.pie.objects.SplitKey|1":                       unitBits,
	"python|kmip.pie.objects.SymmetricKey.<init>|1":            unitBits,
	"python|kmip.pie.objects.SymmetricKey|1":                   unitBits,
	// library pynacl: kdf size is a byte count.
	"python|nacl.pwhash.argon2i.kdf|0":      unitBytes,
	"python|nacl.pwhash.argon2id.kdf|0":     unitBytes,
	"python|nacl.pwhash.scrypt.kdf|0":       unitBytes,
	"python|nacl.secret.Aead.<init>|0":      unitMaterial,
	"python|nacl.secret.Aead|0":             unitMaterial,
	"python|nacl.secret.SecretBox.<init>|0": unitMaterial,
	"python|nacl.secret.SecretBox|0":        unitMaterial,
	// library pyopenssl: PKey.generate_key bits.
	"python|OpenSSL.crypto.PKey.generate_key|1": unitBits,
	// library python-stdlib-crypto: pbkdf2_hmac/scrypt dklen are bytes; hmac and blake2 read the key itself.
	"python|hashlib.blake2b|2":     unitMaterial,
	"python|hashlib.blake2s|2":     unitMaterial,
	"python|hashlib.pbkdf2_hmac|4": unitBytes,
	"python|hashlib.scrypt|6":      unitBytes,
	"python|hmac.HMAC.<init>|0":    unitMaterial,
	"python|hmac.HMAC|0":           unitMaterial,
	"python|hmac.digest|0":         unitMaterial,
	"python|hmac.new|0":            unitMaterial,
	// library rsa: bit_size / nbits are bits.
	"python|rsa.newkeys|0": unitBits,
}
