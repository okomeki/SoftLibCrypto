/*
 * Copyright 2024 okome.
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

import net.siisise.ietf.pkcs.asn1.AlgorithmIdentifier;
import net.siisise.iso.asn1.ASN1;
import net.siisise.iso.asn1.annotation.Implicit;
import net.siisise.iso.asn1.tag.INTEGER;
import net.siisise.iso.asn1.tag.SEQUENCE;
import net.siisise.security.digest.BlockMessageDigest;
import net.siisise.security.digest.DigestAlgorithm;
import net.siisise.security.digest.SHA1;
import net.siisise.security.padding.MGF;

/**
 * RSASSA_PSS のパラメータ.
 * SHAKE128 / SHAKE256 の場合は使わない
 */
public class RSASSA_PSS_params {

    public static final INTEGER trailerFieldBC = new INTEGER(1);
    /**
     * [0] HashAlgorithm.
     * DEFAULT sha1
     */
    @Implicit(0)
    public AlgorithmIdentifier hashAlgorithm = new AlgorithmIdentifier(SHA1.OBJECTIDENTIFIER);
    /**
     * [1] MaskGenAlgorithm
     * DEFAULT mgf1SHA1
     */
    @Implicit(1)
    public AlgorithmIdentifier maskGenAlgorithm;
    /**
     * [2] INTEGER
     * DEFAULT 20
     */
    @Implicit(2)
    public INTEGER saltLength = new INTEGER(20);
    /**
     * [3] TrailerField
     * DEFAULT trailerFieldBC
     */
    @Implicit(3)
    public INTEGER trailerField = trailerFieldBC;

    public RSASSA_PSS decode() {
        BlockMessageDigest hash = DigestAlgorithm.getAlgorithm(hashAlgorithm.algorithm);
        MGF mgf = MGF.decode(maskGenAlgorithm);
        RSASSA_PSS pss = new RSASSA_PSS(hash, mgf, trailerField.intValue());
        return pss;
    }

    public static RSASSA_PSS_params decode(AlgorithmIdentifier alg) {
        if (RSASSA_PSS.OID.equals(alg.algorithm)) {
            SEQUENCE params = (SEQUENCE) alg.parameters;
            RSASSA_PSS_params pss = new RSASSA_PSS_params();
            AlgorithmIdentifier hash = AlgorithmIdentifier.decode((SEQUENCE) params.getContextSpecific("hashAlgorithm", 0, ASN1.SEQUENCE));
            if (hash != null) {
                pss.hashAlgorithm = hash;
            }
            AlgorithmIdentifier mask = AlgorithmIdentifier.decode((SEQUENCE) params.getContextSpecific("maskGenAlgorithm", 1, ASN1.SEQUENCE));
            if (mask != null) {
                pss.maskGenAlgorithm = mask;
            }
            INTEGER salt = (INTEGER) params.getContextSpecific("saltLength", 2, ASN1.INTEGER);
            if (salt != null) {
                pss.saltLength = salt;
            }
            INTEGER trailer = (INTEGER) params.getContextSpecific("trailerField", 3, ASN1.INTEGER);
            if (trailer != null) {
                pss.trailerField = trailer;
            }
            return pss;
        } else {
            throw new IllegalStateException();
        }
    }
}
