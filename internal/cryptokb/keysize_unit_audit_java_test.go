// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package cryptokb_test

// auditedJavaKeySizeRoles classifies every java keySize role; see
// auditedKeySizeRoles for the key format and the units.
var auditedJavaKeySizeRoles = map[string]keySizeUnit{
	// library aerogear-otp-java
	"java|org.jboss.aerogear.security.otp.api.Hmac.<init>|1": unitMaterial,
	// library apache-sshd: keySize is in bits.
	"java|org.apache.sshd.common.Cipher.init|1":                                           unitMaterial,
	"java|org.apache.sshd.common.Mac.init|0":                                              unitMaterial,
	"java|org.apache.sshd.common.cipher.Cipher.init|1":                                    unitMaterial,
	"java|org.apache.sshd.common.config.keys.KeyUtils.generateKeyPair|1":                  unitBits,
	"java|org.apache.sshd.common.mac.Mac.init|0":                                          unitMaterial,
	"java|org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider.<init>|2":     unitBits,
	"java|org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider.setKeySize|0": unitBits,
	// library aws-kms: NumberOfBytes is the data key length in bytes.
	"java|com.amazonaws.services.kms.model.GenerateDataKeyRequest.setNumberOfBytes|0":  unitBytes,
	"java|com.amazonaws.services.kms.model.GenerateDataKeyRequest.withNumberOfBytes|0": unitBytes,
	// library azure-keyvault-certificates-java: setKeySize is documented in bits (2048, 3072, 4096).
	"java|com.azure.security.keyvault.certificates.models.CertificatePolicy.setKeySize|0": unitBits,
	// library azure-keyvault-keys-java: CreateRsaKeyOptions.setKeySize is the modulus size in bits.
	"java|com.azure.security.keyvault.keys.models.CreateRsaKeyOptions.setKeySize|0": unitBits,
	// library azure-keyvault-keys-java-4.3: CreateOctKeyOptions.setKeySize is in bits (128, 192, 256).
	"java|com.azure.security.keyvault.keys.models.CreateOctKeyOptions.setKeySize|0": unitBits,
	// library bouncycastle: Parameter generators and RSAKeyGenerationParameters take a strength or L in bits.
	"java|org.bouncycastle.asn1.nist.NISTNamedCurves.getByName|0":                   unitCurve,
	"java|org.bouncycastle.asn1.sec.SECNamedCurves.getByName|0":                     unitCurve,
	"java|org.bouncycastle.asn1.teletrust.TeleTrusTNamedCurves.getByName|0":         unitCurve,
	"java|org.bouncycastle.asn1.x9.ECNamedCurveTable.getByName|0":                   unitCurve,
	"java|org.bouncycastle.crypto.ec.CustomNamedCurves.getByName|0":                 unitCurve,
	"java|org.bouncycastle.crypto.generators.DHParametersGenerator.init|0":          unitBits,
	"java|org.bouncycastle.crypto.generators.DSAParametersGenerator.init|0":         unitBits,
	"java|org.bouncycastle.crypto.generators.ElGamalParametersGenerator.init|0":     unitBits,
	"java|org.bouncycastle.crypto.params.DSAParameterGenerationParameters.<init>|0": unitBits,
	"java|org.bouncycastle.crypto.params.KeyParameter.<init>|0":                     unitMaterial,
	"java|org.bouncycastle.crypto.params.RSAKeyGenerationParameters.<init>|2":       unitBits,
	"java|org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec|0":                unitCurve,
	"java|org.bouncycastle.jce.spec.ECNamedCurveGenParameterSpec.<init>|0":          unitCurve,
	// library bouncycastle-lms
	"java|org.bouncycastle.pqc.crypto.lms.LMSPrivateKeyParameters.<init>|5": unitMaterial,
	// library bouncycastle-lms-1.86
	"java|org.bouncycastle.crypto.params.LMSPrivateKeyParameters.<init>|5": unitMaterial,
	// library bouncycastle-openpgp
	"java|org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder.build|0":      unitMaterial,
	"java|org.bouncycastle.openpgp.operator.jcajce.JcePGPDataEncryptorBuilder.build|0": unitMaterial,
	// library bouncycastle-pqc-jcajce: keySizeInBits says its unit.
	"java|org.bouncycastle.jcajce.spec.KEMExtractSpec.<init>|3":          unitBits,
	"java|org.bouncycastle.jcajce.spec.KEMExtractSpec.Builder.<init>|3":  unitBits,
	"java|org.bouncycastle.jcajce.spec.KEMGenerateSpec.<init>|2":         unitBits,
	"java|org.bouncycastle.jcajce.spec.KEMGenerateSpec.Builder.<init>|2": unitBits,
	"java|org.bouncycastle.jcajce.spec.KEMParameterSpec.<init>|1":        unitBits,
	// library bouncycastle-smime-1.46: generate keySize is the content-encryption key size in bits.
	"java|org.bouncycastle.mail.smime.SMIMEEnvelopedGenerator.addKEKRecipient|0": unitMaterial,
	"java|org.bouncycastle.mail.smime.SMIMEEnvelopedGenerator.generate|2":        unitBits,
	// library commons-codec-blake3
	"java|org.apache.commons.codec.digest.Blake3.initKeyedHash|0": unitMaterial,
	// library commons-codec-hmacutils
	"java|org.apache.commons.codec.digest.HmacUtils.<init>|1":            unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.getHmacMd5|0":        unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.getHmacSha1|0":       unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.getHmacSha256|0":     unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.getHmacSha384|0":     unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.getHmacSha512|0":     unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.getInitializedMac|1": unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.hmacMd5Hex|0":        unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.hmacMd5|0":           unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.hmacSha1Hex|0":       unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.hmacSha1|0":          unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.hmacSha256Hex|0":     unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.hmacSha256|0":        unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.hmacSha384Hex|0":     unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.hmacSha384|0":        unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.hmacSha512Hex|0":     unitMaterial,
	"java|org.apache.commons.codec.digest.HmacUtils.hmacSha512|0":        unitMaterial,
	// library fusionauth-jwt
	"java|io.fusionauth.jwt.hmac.HMACSigner.newSHA256Signer|0":      unitMaterial,
	"java|io.fusionauth.jwt.hmac.HMACSigner.newSHA384Signer|0":      unitMaterial,
	"java|io.fusionauth.jwt.hmac.HMACSigner.newSHA512Signer|0":      unitMaterial,
	"java|io.fusionauth.jwt.hmac.HMACVerifier.newVerifier|0":        unitMaterial,
	"java|org.primeframework.jwt.hmac.HMACSigner.newSHA256Signer|0": unitMaterial,
	"java|org.primeframework.jwt.hmac.HMACSigner.newSHA384Signer|0": unitMaterial,
	"java|org.primeframework.jwt.hmac.HMACSigner.newSHA512Signer|0": unitMaterial,
	"java|org.primeframework.jwt.hmac.HMACVerifier.newVerifier|0":   unitMaterial,
	// library googleauth: setSecretBits is a count of bits.
	"java|com.warrenstrange.googleauth.GoogleAuthenticatorConfig.GoogleAuthenticatorConfigBuilder.setSecretBits|0": unitBits,
	// library hutool-crypto
	"java|cn.hutool.crypto.SecureUtil.aes|0":            unitMaterial,
	"java|cn.hutool.crypto.SecureUtil.desede|0":         unitMaterial,
	"java|cn.hutool.crypto.SecureUtil.des|0":            unitMaterial,
	"java|cn.hutool.crypto.SecureUtil.hmacMd5|0":        unitMaterial,
	"java|cn.hutool.crypto.SecureUtil.hmacSha1|0":       unitMaterial,
	"java|cn.hutool.crypto.SecureUtil.hmacSha256|0":     unitMaterial,
	"java|cn.hutool.crypto.SecureUtil.hmac|1":           unitMaterial,
	"java|cn.hutool.crypto.SecureUtil.zuc128|0":         unitMaterial,
	"java|cn.hutool.crypto.SecureUtil.zuc256|0":         unitMaterial,
	"java|cn.hutool.crypto.SmUtil.hmacSm3|0":            unitMaterial,
	"java|cn.hutool.crypto.SmUtil.sm4|0":                unitMaterial,
	"java|cn.hutool.crypto.digest.DigestUtil.hmac|1":    unitMaterial,
	"java|cn.hutool.crypto.digest.HMac.<init>|1":        unitMaterial,
	"java|cn.hutool.crypto.symmetric.AES.<init>|0":      unitMaterial,
	"java|cn.hutool.crypto.symmetric.ChaCha20.<init>|0": unitMaterial,
	"java|cn.hutool.crypto.symmetric.DES.<init>|0":      unitMaterial,
	"java|cn.hutool.crypto.symmetric.DESede.<init>|0":   unitMaterial,
	"java|cn.hutool.crypto.symmetric.SM4.<init>|0":      unitMaterial,
	// library java-jwt
	"java|com.auth0.jwt.algorithms.Algorithm.HMAC256|0": unitMaterial,
	"java|com.auth0.jwt.algorithms.Algorithm.HMAC384|0": unitMaterial,
	"java|com.auth0.jwt.algorithms.Algorithm.HMAC512|0": unitMaterial,
	// library jdk-crypto: KeyGenerator.init, KeyPairGenerator.initialize and RSAKeyGenParameterSpec take bits.
	"java|java.security.KeyPairGenerator.initialize|0":        unitBits,
	"java|java.security.spec.ECGenParameterSpec.<init>|0":     unitCurve,
	"java|java.security.spec.RSAKeyGenParameterSpec.<init>|0": unitBits,
	"java|javax.crypto.KeyGenerator.init|0":                   unitBits,
	"java|javax.crypto.spec.SecretKeySpec.<init>|0":           unitMaterial,
	// library jjwt
	"java|io.jsonwebtoken.security.Keys.hmacShaKeyFor|0": unitMaterial,
	// library jose4j: keyLengthInBits and bits say their unit.
	"java|org.jose4j.jwk.OctJwkGenerator.generateJwk|0": unitBits,
	"java|org.jose4j.jwk.RsaJwkGenerator.generateJwk|0": unitBits,
	"java|org.jose4j.keys.RsaKeyUtil.generateKeyPair|0": unitBits,
	// library jsch: genKeyPair key_size is the key size in bits.
	"java|com.jcraft.jsch.KeyPair.genKeyPair|2": unitBits,
	// library kalium
	"java|org.abstractj.kalium.crypto.Aead.<init>|0":            unitMaterial,
	"java|org.abstractj.kalium.crypto.Hash.blake2|1":            unitMaterial,
	"java|org.abstractj.kalium.crypto.SecretBox.<init>|0":       unitMaterial,
	"java|org.abstractj.kalium.keys.AuthenticationKey.<init>|0": unitMaterial,
	// library lazysodium: Key.generate and cryptoGenericHashKeygen take a byte count; the other roles read the key itself.
	"java|com.goterl.lazysodium.interfaces.GenericHash.Lazy.cryptoGenericHashKeygen|0": unitBytes,
	"java|com.goterl.lazysodium.utils.Key.fromBytes|0":                                 unitMaterial,
	"java|com.goterl.lazysodium.utils.Key.generate|1":                                  unitBytes,
	// library nimbus-jose-jwt: RSAKeyGenerator(size) is the modulus size in bits.
	"java|com.nimbusds.jose.jwk.gen.RSAKeyGenerator.<init>|0": unitBits,
	// library password4j: PBKDF2 length is the derived key length in bits, as JCA PBEKeySpec takes it.
	"java|com.password4j.CompressedPBKDF2Function.getInstance|2": unitBits,
	"java|com.password4j.PBKDF2Function.getInstance|2":           unitBits,
}
