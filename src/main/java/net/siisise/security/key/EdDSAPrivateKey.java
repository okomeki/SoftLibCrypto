/*
 * Copyright 2025 okome.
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
package net.siisise.security.key;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.util.Arrays;
import net.siisise.bind.format.TypeFormat;
import net.siisise.ietf.pkcs.asn1.AlgorithmIdentifier;
import net.siisise.ietf.pkcs8.OneAsymmetricKey;
import net.siisise.iso.asn1.tag.ASN1DERFormat;
import net.siisise.iso.asn1.tag.OCTETSTRING;
import net.siisise.security.ec.EdWards;
import net.siisise.security.ec.EdWards25519;
import net.siisise.security.ec.EdWards448;

/**
 * EdDSA 秘密鍵.
 * Ed25519
 * Ed448
 * Ed25519ph
 * Ed448ph
 * X25519, X448 は別
 * 
 * JDK は 15以降でサポートされる
 */
public class EdDSAPrivateKey implements PrivateKey,ASN1PrivateKey {

    final EdWards curve;
    final byte[] key;
    private final byte[] prefix;
    // 公開鍵 s と 座標 A
    final BigInteger s;
    private byte[] A;

    /**
     * Ed25519の曲線で初期化.
     * @param k 秘密鍵 OCTETSTRING の中
     */
    public EdDSAPrivateKey(byte[] k) {
        this(k.length > 32 ? new EdWards448() : new EdWards25519(), k);
    }

    /**
     * EdDSA 初期.
     * @param curve 曲線
     * @param k 秘密鍵
     */
    public EdDSAPrivateKey(EdWards curve, byte[] k) {
        this.curve = curve;
        this.key = k.clone();
        byte[] h = curve.H().digest(key);
        int hlen = curve.b / 8;
        byte[] hc = Arrays.copyOfRange(h, 0, hlen);
        s = curve.cuts(hc).mod(curve.L);
//        A = curve.nE(s).encXY();
        prefix = Arrays.copyOfRange(h, hlen, hlen*2);
    }

    /**
     * ハッシュ化された鍵
     * EdDSAでは乱数の代わりに使われる
     *
     * @return ハッシュ化された秘密鍵
     */
    public byte[] getPrefix() {
/*
        if (prefix == null) {
            byte[] h = curve.H().digest(key);
            int hlen = curve.b / 8;
            prefix = Arrays.copyOfRange(h, hlen, hlen*2);
        }
*/
        return prefix;
    }

    public BigInteger gets() {
        return s;
    }

    public byte[] getA() {
        if (A == null) {
            A = curve.nE(s).encXY();
        }
        return A;
    }

    @Override
    public String getAlgorithm() {
        return curve.name;
    }

    @Override
    public String getFormat() {
        return "EdDSA";
    }

    /**
     * OBJECT IDENTIFIERのみのAlgorithmIdentifier ?
     * @return AlgorithmIdentifier
     */
    @Override
    public AlgorithmIdentifier getAlgorithmIdentifier() {
        return new AlgorithmIdentifier(curve.oid, null);
    }

    /**
     * 
     * @return OCTETSTRING
     */
    @Override
    public OCTETSTRING getPrivateKeyASN1() {
        return new OCTETSTRING(this.key);
    }

    /**
     * 素の鍵. EdDSA PrivateKey
     * OCTETSTRING なのでラップなし
     * @return 鍵
     */
    @Override
    public OCTETSTRING getPrivateKey() {
        return new OCTETSTRING(this.key);
    }

    /**
     * OneAsymmetricKey X.509 DER 鍵
     *
     * @return OneAsymmetricKey
     */
    @Override
    public byte[] getEncoded() {
        return rebind(new ASN1DERFormat());
    }

    /**
     * ToDo: いらない?
     * @return 
     */
    public byte[] getPKCS8Encoded() {
        ASN1DERFormat af = new ASN1DERFormat();
        OneAsymmetricKey k = new OneAsymmetricKey(curve.oid, rebind(af));
        return k.rebind(af);
    }

    /**
     * PrivateKeyInfo の privateKey PrivateKeyの内側の形式
     *
     * @param <T>
     * @param format
     * @return
     */
    @Override
    public <T> T rebind(TypeFormat<T> format) {
        return (T)getPrivateKeyASN1().rebind(format);
    }

    public EdDSAPublicKey getPublicKey() {
        return new EdDSAPublicKey(curve, getA());
    }

    public EdWards getCurve() {
        return curve;
    }
}
