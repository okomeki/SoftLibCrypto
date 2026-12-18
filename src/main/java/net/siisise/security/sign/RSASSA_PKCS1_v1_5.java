/*
 * Copyright 2023 okome.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package net.siisise.security.sign;

import java.security.MessageDigest;
import java.util.Arrays;
import net.siisise.ietf.pkcs1.PKCS1;
import net.siisise.iso.asn1.tag.OBJECTIDENTIFIER;
import net.siisise.security.digest.SHA1;
import net.siisise.security.digest.SHA256;
import net.siisise.security.key.RSAMiniPrivateKey;
import net.siisise.security.key.RSAPublicKey;

/**
 * 互換性のためにあるらしい.
 * MessageDigest が1つ必要
 * PKCS #7 RFC 2315
 */
public class RSASSA_PKCS1_v1_5 extends RSASSA {
    
//    static final OBJECTIDENTIFIER PKCS1 = new OBJECTIDENTIFIER("1.2.840.113549.1.1");
//    static final OBJECTIDENTIFIER sha224WithRSAEncryption = pkcs1.sub(14);
    static final OBJECTIDENTIFIER nistAlgorithm = SHA256.nistAlgorithm;
    static final OBJECTIDENTIFIER sigAlgs = nistAlgorithm.sub(3);
    static final OBJECTIDENTIFIER md2WithRSAEncryption = PKCS1.md2WithRSAEncryption; // RFC 3213
    static final OBJECTIDENTIFIER md4WithRSAEncryption = PKCS1.md4WithRSAEncryption; // RFC 3213
    static final OBJECTIDENTIFIER md5WithRSAEncryption = PKCS1.md5WithRSAEncryption; // RFC 3213 3279
    static final OBJECTIDENTIFIER sha1WithRSAEncryption = PKCS1.sha1WithRSAEncryption; // RFC 3279,8017
    static final OBJECTIDENTIFIER sha224WithRSAEncryption = PKCS1.sha224WithRSAEncryption; // RFC 4055,8017
    static final OBJECTIDENTIFIER sha256WithRSAEncryption = PKCS1.sha256WithRSAEncryption;
    static final OBJECTIDENTIFIER sha384WithRSAEncryption = PKCS1.sha384WithRSAEncryption;
    static final OBJECTIDENTIFIER sha512WithRSAEncryption = PKCS1.sha512WithRSAEncryption;
    static final OBJECTIDENTIFIER sha512_224WithRSAEncryption = PKCS1.sha512_224WithRSAEncryption; // RFC 8017
    static final OBJECTIDENTIFIER sha512_256WithRSAEncryption = PKCS1.sha512_256WithRSAEncryption;
    static final OBJECTIDENTIFIER idRsassaPkcs1v1_5WithSha3_224 = sigAlgs.sub(13); // RFC 9688 3.1.
    static final OBJECTIDENTIFIER idRsassaPkcs1v1_5WithSha3_256 = sigAlgs.sub(14);
    static final OBJECTIDENTIFIER idRsassaPkcs1v1_5WithSha3_384 = sigAlgs.sub(15);
    static final OBJECTIDENTIFIER idRsassaPkcs1v1_5WithSha3_512 = sigAlgs.sub(16);

    /**
     * 省略時 SHA-1 を使用(非推奨)
     */
    public RSASSA_PKCS1_v1_5() {
        this(new SHA1());
    }

    /**
     * @param md ダイジェストを直接指定
     */
    public RSASSA_PKCS1_v1_5(MessageDigest md) {
        super(new EMSA_PKCS1_v1_5(md));
    }

    /**
     * 秘密鍵で署名.
     * @param skey private key 私有鍵
     * @return 
     */
    @Override
    public byte[] sign(RSAMiniPrivateKey skey) {
        int k = (skey.getModulus().bitLength() + 7) / 8;
        byte[] EM = emsa.encode(k);
        return skey.rsasp1(EM, k);
    }

    /**
     * 公開鍵で検証.
     * @param pub 公開鍵
     * @param S 署名
     * @return 
     */
    @Override
    public boolean verify(RSAPublicKey pub, byte[] S) {
        int k = (pub.getModulus().bitLength() + 7) / 8;
        if (S.length != k) {
            throw new SecurityException("invalid signature");
        }
        byte[] EM;
        try {
            EM = pub.rsavp1(S,k);
        } catch (SecurityException e) {
            if ( e.getMessage().equals("signature representative out of range")) {
                throw new SecurityException("invalid signature");
            } else if ( e.getMessage().equals("integer too large")) {
                throw new SecurityException("invalid signature");
            }
            throw new SecurityException();
        }
        byte[] EMd;
        try {
            EMd = emsa.encode(k);
        } catch (SecurityException e) {
            if (e.getMessage().equals("message too long")) {
                throw new SecurityException("message too long");
            } else if ( e.getMessage().equals("intended encoded message length too short")) {
                throw new SecurityException("RSA modulus too short");
            }
            throw new SecurityException();
        }
        return Arrays.equals(EM, EMd);
    }
    
}
