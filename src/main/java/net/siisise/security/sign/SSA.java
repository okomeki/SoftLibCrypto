/*
 * Copyright 2026 okome.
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
import net.siisise.ietf.pkcs.asn1.AlgorithmIdentifier;
import net.siisise.ietf.pkcs1.PKCS1;
import net.siisise.iso.asn1.tag.OBJECTIDENTIFIER;
import net.siisise.security.digest.MD2;
import net.siisise.security.digest.MD4;
import net.siisise.security.digest.MD5;
import net.siisise.security.digest.SHA1;
import net.siisise.security.digest.SHA224;
import net.siisise.security.digest.SHA256;
import net.siisise.security.digest.SHA3224;
import net.siisise.security.digest.SHA3256;
import net.siisise.security.digest.SHA3384;
import net.siisise.security.digest.SHA3512;
import net.siisise.security.digest.SHA384;
import net.siisise.security.digest.SHA512;
import net.siisise.security.digest.SHA512224;
import net.siisise.security.digest.SHA512256;
import net.siisise.security.digest.SHAKE128;

/**
 * RFC 8017 A.2. ぐらい
 */
public class SSA {

    /**
     *
     * @param oid 2.16.
     * @return
     */
    public static SignVerify decode(OBJECTIDENTIFIER oid) {
        MessageDigest md;

        if (PKCS1.rsaEncryption.equals(oid)) {
            return new RSASP1();
        } else if (PKCS1.sha512WithRSAEncryption.equals(oid)) { // RSASSA_PKCS1_V1_5
            md = new SHA512();
        } else if (PKCS1.sha384WithRSAEncryption.equals(oid)) {
            md = new SHA384();
        } else if (PKCS1.sha256WithRSAEncryption.equals(oid)) {
            md = new SHA256();
        } else if (PKCS1.sha224WithRSAEncryption.equals(oid)) {
            md = new SHA224();
        } else if (PKCS1.sha512_256WithRSAEncryption.equals(oid)) {
            md = new SHA512256();
        } else if (PKCS1.sha512_224WithRSAEncryption.equals(oid)) {
            md = new SHA512224();
        } else if (RSASSA_PKCS1_v1_5.idRsassaPkcs1v1_5WithSha3_224.equals(oid)) {
            md = new SHA3224();
        } else if (RSASSA_PKCS1_v1_5.idRsassaPkcs1v1_5WithSha3_256.equals(oid)) {
            md = new SHA3256();
        } else if (RSASSA_PKCS1_v1_5.idRsassaPkcs1v1_5WithSha3_384.equals(oid)) {
            md = new SHA3384();
        } else if (RSASSA_PKCS1_v1_5.idRsassaPkcs1v1_5WithSha3_512.equals(oid)) {
            md = new SHA3512();
        } else if (PKCS1.md2WithRSAEncryption.equals(oid)) {
            md = new MD2();
        } else if (PKCS1.md4WithRSAEncryption.equals(oid)) {
            md = new MD4();
        } else if (PKCS1.md5WithRSAEncryption.equals(oid)) {
            md = new MD5();
        } else if (PKCS1.sha1WithRSAEncryption.equals(oid)) {
            md = new SHA1();
        } else {
            return null;
        }
        return new RSASSA_PKCS1_v1_5(md);
    }

    public static SignVerify decode(AlgorithmIdentifier alg) {
        if (ECDSA.ecdsa_with_SHA256.equals(alg.algorithm)) {
            return new ECDSA(new SHA256());
        } else if (ECDSA.ecdsa_with_SHA384.equals(alg.algorithm)) {
            return new ECDSA(new SHA384());
        } else if (ECDSA.ecdsa_with_SHA512.equals(alg.algorithm)) {
            return new ECDSA(new SHA512());
        } else if (ECDSA.ecdsa_with_SHA224.equals(alg.algorithm)) {
            return new ECDSA(new SHA224());
        }
        SignVerify ssa = decode(alg.algorithm);
        if (ssa == null) {
            if (RSASSA_PSS.OID.equals(alg.algorithm)) {
                RSASSA_PSS_params ps = RSASSA_PSS_params.decode(alg);
                return ps.decode();
            } else if (RSASSA_PSS.RSASSA_PSS_SHAKE128.equals(alg.algorithm)) {
                return new RSASSA_PSS(new SHAKE128(), new SHAKE128(), 32);
            } else if (RSASSA_PSS.RSASSA_PSS_SHAKE256.equals(alg.algorithm)) {

            }
        }
        throw new UnsupportedOperationException();
    }
}
