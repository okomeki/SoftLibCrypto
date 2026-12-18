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

import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import net.siisise.bind.format.TypeFormat;
import net.siisise.block.ByteBlock;
import net.siisise.block.EditBlock;
import net.siisise.block.ReadableBlock;
import net.siisise.block.ReadablePoolBlock;
import net.siisise.io.Input;
import net.siisise.io.Output;
import net.siisise.io.PacketA;
import net.siisise.iso.asn1.tag.ASN1DERFormat;
import net.siisise.iso.asn1.tag.OBJECTIDENTIFIER;
import net.siisise.iso.asn1.tag.OCTETSTRING;
import net.siisise.iso.asn1.tag.SEQUENCE;
import net.siisise.iso.asn1.tag.SEQUENCEMap;
import net.siisise.lang.Bin;
import net.siisise.security.digest.BlockMessageDigest;
import net.siisise.security.ec.EdWards;
import net.siisise.security.ec.EdWards25519;
import net.siisise.security.ec.EdWards448;
import net.siisise.security.key.EdDSAPrivateKey;
import net.siisise.security.key.EdDSAPublicKey;

/**
 * RFC 8032 EdDSA nonce 確定的
 * 公開鍵 32byte 256bit
 * 秘密鍵
 * 署名 64byte 512bit
 */
public class EdDSA extends Output.AbstractOutput implements SignVerify {

    public static final OBJECTIDENTIFIER X25519 = new OBJECTIDENTIFIER("1.3.101.110");
    public static final OBJECTIDENTIFIER X448 = new OBJECTIDENTIFIER("1.3.101.111");
    public static final OBJECTIDENTIFIER Ed25519 = new OBJECTIDENTIFIER("1.3.101.112");
    public static final OBJECTIDENTIFIER Ed448 = new OBJECTIDENTIFIER("1.3.101.113");
// 以下draftで削除
//    public static final OBJECTIDENTIFIER Ed25519ph = new OBJECTIDENTIFIER("1.3.101.114");
//    public static final OBJECTIDENTIFIER Ed448ph = new OBJECTIDENTIFIER("1.3.101.115");

    public static EdWards25519 init25519() {
        return new EdWards25519();
    }

    public static EdWards448 init448() {
        return new EdWards448();
    }

    /**
     * Ed25519 32byte 256bit
     * Ed448
     */
    EdDSAPrivateKey pkey;
    EdDSAPublicKey pubKey;
    EdWards curve;
    BlockMessageDigest H;
    boolean phflag;
    byte[] context;
    BlockMessageDigest PH;

    byte[] dom;
    Output m2;

    public EdDSA() {
    }

    public EdDSA(EdDSAPrivateKey k) {
        this(k, null);
    }

    /**
     *
     * @param k private key
     * @param context
     */
    public EdDSA(EdDSAPrivateKey k, byte[] context) {
        this(k, false, context);
    }

    /**
     *
     * @param k private key
     * @param ph prehash flag
     * @param context
     */
    public EdDSA(EdDSAPrivateKey k, boolean ph, byte[] context) {
        pkey = k;
        curve = k.getCurve();
        dom = curve.dom(ph, context);
        phflag = ph;
        this.context = context;
        preSign();
    }

    public EdDSA(EdDSAPublicKey pub) {
        this(pub, false, null);
    }

    public EdDSA(EdDSAPublicKey pub, byte[] context) {
        this(pub, false, context);
    }

    /**
     *
     * @param pub 公開鍵
     * @param ph prehash flag
     * @param context context
     */
    public EdDSA(EdDSAPublicKey pub, boolean ph, byte[] context) {
        pubKey = pub;
        curve = pub.getCurve();
        dom = curve.dom(ph, context);
        phflag = ph;
        this.context = context; // dom再生成用
        if (ph) {
            m2 = curve.H();
        } else {
            m2 = new PacketA();
        }
        PH = null; // 秘密鍵系がないのでnull
    }

    /**
     * 秘密鍵長?
     *
     * @return 秘密鍵長(バイト)
     */
    @Override
    public int getKeyLength() {
        return curve.b / 8;
    }

    @Override
    public void update(byte[] src, int offset, int length) {
        if (PH != null) {
            PH.update(src, offset, length);
        }
        m2.write(src, offset, length);
    }

    public void write(ReadableBlock src, int offset, int length) {
        ReadableBlock b = src.sub(offset, length);
        write(b);
    }

    @Override
    public long write(Input src) {
        long p;
        long ret = src.length();
        if (src instanceof ReadableBlock) {
            ReadableBlock b = (ReadableBlock) src;
            p = b.backLength();
            if (p != 0) {
                b = b.sub(p, ret);
            }
            if (m2 instanceof PacketA) {
                ReadableBlock s = new ByteBlock(((PacketA) m2).toByteArray());
                m2 = new ReadablePoolBlock();
                ((ReadablePoolBlock) m2).addDirectNext(s);
            }

            m2.write(b);
            b.seek(0);
            if (PH != null) {
                PH.update(b);
                b.seek(0);
            }

        } else {
            byte[] d = src.toByteArray();
            if (PH != null) {
                PH.update(d);
            }
            m2.write(d);
        }
        return ret;
    }

    /**
     * 秘密鍵.
     * RFC 8410 CurvePrivateKey の形式
     * PKCS #8 の privateKey OCTETSTRING
     *
     * @param curve 曲線
     * @return OCTETSTRING な形式?
     */
    public byte[] genPrvKey(EdWards curve) {
        byte[] key = new byte[curve.b / 8]; // ?
        SecureRandom srnd;
        try {
            srnd = SecureRandom.getInstanceStrong();
            srnd.nextBytes(key);
            this.curve = curve;
            pkey = new EdDSAPrivateKey(curve, key);
            dom = curve.dom(phflag, context);
            preSign();
            OCTETSTRING oct = new OCTETSTRING(key);
            ASN1DERFormat der = new ASN1DERFormat();
            return oct.rebind(der);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /**
     * 5.1.5. 鍵の生成
     * 公開鍵
     *
     * @return 公開鍵
     */
    public byte[] genPubKey() {
        if (pubKey == null) {
            pubKey = pkey.getPublicKey();
        }
        return pubKey.getA();
    }

    void preSign() {
        //r = H(dom || prefix || M)
        if (pkey != null) {
            H = curve.H();
            H.update(dom);
            H.update(pkey.getPrefix());
        } else {
            H = null;
        }
        
        if (phflag) {
            PH = null;
            m2 = curve.H();
        } else {
            PH = H;
            m2 = new PacketA();
        }
    }

    /**
     * RFC 8032 5.1.6. Sign
     * RFC 8032 5.2.6. Sign
     * 2.のPH(M)の後、r生成から
     */
    @Override
    public byte[] sign() {
        return sign(new LEFormat(curve.b));
    }

    public <V> V sign(TypeFormat<V> format) {
        if (phflag) { // m2 をハッシュ化してから PH 側へ
            byte[] pre = ((BlockMessageDigest)m2).digest();
            //r = H(dom || prefix || M)
            H.update(pre);
            //    PH = H; // r用
            m2 = EditBlock.wrap(pre); // k用
        }

        // 2.
        BigInteger r = Bin.lbtobi(H.digest()).mod(curve.L);
        // 3.
        byte[] R = curve.nE(r).encXY(); // チェック済み
        // k
        if (m2 instanceof ReadableBlock) {
            ((ReadableBlock) m2).seek(0);
        }
        BigInteger k = k(R, pkey.getA(), (Input) m2);
        BigInteger s = pkey.gets();
        BigInteger S = r.add(k.multiply(s)).mod(curve.L);

        SEQUENCEMap d = new SEQUENCEMap();
        d.put("r", R);
        d.put("s", S);

        preSign();
        return (V) d.rebind(format);
    }

    /**
     * k = H( dom( ) || R, A, M )
     */
    private BigInteger k(byte[] R, byte[] A, Input M) {
        BlockMessageDigest h = curve.H();
        h.write(dom);
        h.write(R);
        h.write(A);
        h.write(M);
        return Bin.lbtobi(h.digest()).mod(curve.L);
    }

    /**
     * 検証. Verify.
     * 
     * @param sign R | S
     * @return
     */
    @Override
    public boolean verify(byte[] sign) {
        byte[] Ab = genPubKey();
        int hlen = curve.b / 8;
        byte[] Rb = Arrays.copyOfRange(sign, 0, hlen);
        BigInteger S = Bin.lbtobi(Arrays.copyOfRange(sign, hlen, hlen * 2));
        if (sign.length != hlen*2 || S.compareTo(curve.L) >= 0) {
            throw new IllegalStateException();
        }
        Input in;
        if (phflag) {
            in = ReadableBlock.wrap(((BlockMessageDigest)m2).digest());
        } else {
            in = (Input) m2;
        }
        BigInteger k = k(Rb, Ab, in);
        preSign();
        EdWards.Point R = curve.decXY(Rb);
        EdWards.Point A = curve.decXY(Ab);
        EdWards.Point RkA = R.add(A.nE(k));
        EdWards.Point SB = curve.nE(S);
        return SB.equals(RkA);
    }
}
