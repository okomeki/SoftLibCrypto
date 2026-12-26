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
package net.siisise.security.ec;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import net.siisise.bind.format.TypeFormat;
import net.siisise.ietf.pkcs1.PKCS1;
import net.siisise.io.PacketA;
import net.siisise.iso.asn1.tag.OBJECTIDENTIFIER;
import net.siisise.iso.asn1.tag.SEQUENCEMap;

/**
 * ECDSA, EdDSA の楕円曲線
 *
 * EC y^2 = add^3 + a * add + b 基準は add
 *
 * EdDSA 基準は y
 */
public abstract class EllipticCurve {

    static final List<EllipticCurve> ALL = new ArrayList<>();
    static final List<EllipticCurve> LIST = new ArrayList<>();
    static final List<EllipticCurve> OBSOLO_LIST = new ArrayList<>();
    static final Map<String,EllipticCurve> OIDMAP = new HashMap<>();
    static final Map<String,EllipticCurve> CODEMAP = new HashMap<>();
    
    /**
     * Curvep 内に移動するかも
     */
    public class Point {

        BigInteger x;
        BigInteger y;
        BigInteger z;

        Point(BigInteger x, BigInteger y) {
            z = BigInteger.ONE;
            this.x = x;
            this.y = y;
        }

        Point(BigInteger x, BigInteger y, BigInteger z) {
            this.x = x;
            this.y = y;
            this.z = z;
        }

        public BigInteger getX() {
            reset();
            return x;
        }

        public BigInteger getY() {
            reset();
            return y;
        }

        /**
         * 仮.
         *
         * @param <T> 型
         * @param format 型
         * @return xyデータ
         */
        public <T> T encXY(TypeFormat<T> format) {
            reset();
            SEQUENCEMap xy = new SEQUENCEMap();
            xy.put("x", x);
            xy.put("y", y);
            return format.arrayFormat(xy);
        }

        /**
         * SEC1 2.3.3 非圧縮. ゼロ 00 非圧縮 04
         *
         * @return 04|x|y
         */
        public byte[] encXY() {
//            reset();
            if (x.equals(BigInteger.ZERO) && y.equals(BigInteger.ZERO)) {
                return new byte[]{0};
            } else {
                PacketA d = new PacketA();
                d.write(4);
                d.write(encX());
                d.write(encY());
                return d.toByteArray();
            }
        }

        public byte[] encX() {
            reset();
            return PKCS1.I2OSP(x, plen);
        }

        public byte[] encY() {
            reset();
            return PKCS1.I2OSP(y, plen);
        }

        /**
         * SEC1 2.3.3 圧縮. ゼロ 00 圧縮 02, 03
         *
         * @return 圧縮
         */
        public byte[] encLXY() {
            reset();
            if (x.equals(BigInteger.ZERO) && y.equals(BigInteger.ZERO)) {
                return new byte[]{0};
            } else {
                int by = y.mod(BigInteger.TWO).intValue() + 2;
                PacketA d = new PacketA();
                d.write(by);
                d.write(encX());
                return d.toByteArray();
            }
        }

        void reset() {
            if (!z.equals(BigInteger.ONE)) {
                BigInteger inv = inv(z);
                x = mul(x, inv);
                y = mul(y, inv);
                z = BigInteger.ONE;
            }
        }

        boolean equals(Point b) {
            return (mul(x, b.z).equals(mul(b.x, z))) && (mul(y, b.z).equals(mul(b.y, z)));
        }

        public Point x(BigInteger n) {
            throw new IllegalStateException();
        }

        public boolean yf() {
            return (y.mod(BigInteger.TWO).intValue() & 1) == 1;
        }
    }

    public final OBJECTIDENTIFIER oid;
    public final BigInteger p;
    public final int pblen;
    final int plen;

    /**
     * order. G から利用可能な範囲. pよりcofactor分小さいことがある powで使えるのかもしれない
     */
    public final BigInteger n;
    /**
     * cofactor 余因子
     */
    public final int h;

    @Override
    public boolean equals(Object o) {
        if (o instanceof EllipticCurve) {
            EllipticCurve c = (EllipticCurve) o;
            return p.equals(c.p) && n.equals(c.n) && h == c.h;
        }
        return false;
    }

    /**
     *
     * @param p prime Fp
     * @param order n
     * @param h cofactor
     */
    EllipticCurve(OBJECTIDENTIFIER oid, BigInteger p, BigInteger order, int h) {
        this.oid = oid;
        this.p = p;
        pblen = p.bitLength();
        plen = (pblen + 7) / 8;
        n = order;
        this.h = h;
    }

    /**
     *
     * @param p prime Fp
     * @param order n
     * @param h cofactor
     */
    EllipticCurve(BigInteger p, BigInteger order, int h) {
        oid = null;
        this.p = p;
        pblen = p.bitLength();
        plen = (pblen + 7) / 8;
        n = order;
        this.h = h;
    }

    public OBJECTIDENTIFIER getOID() {
        return oid;
    }

    public BigInteger getP() {
        return p;
    }

    /**
     * p ビット長.
     * @return 
     */
    public int getPlen() {
        return pblen;
    }

    /**
     * p バイト長.
     * @return 
     */
    public int getPBlen() {
        return plen;
    }

    /**
     * order
     *
     * @return order
     */
    public BigInteger getN() {
        return n;
    }

    public BigInteger getOrder() {
        return n;
    }

    /**
     * Point convert.
     *
     * @param x 主軸?
     * @param y y
     * @return Point
     */
    public Point toPoint(BigInteger x, BigInteger y) {
        return new Point(x, y);
    }

    public interface ECPoint<P extends ECPoint> {

        /**
         * SEC 1 2.3.3 00 または 04 ではじまる座標
         *
         * @return 04 | x | y
         */
        byte[] encXY();

        byte[] encX();

        byte[] encY();

        BigInteger getX();

        BigInteger getY();

        /**
         * n倍する.
         *
         * @param n 倍数
         * @return nG など
         */
        P x(BigInteger n);

        /**
         * 加算する. R の計算に利用.
         *
         * @param a 別Point
         * @return this + a
         */
        P add(P a);
//        P x2();
    }

    public ECPoint xG(BigInteger p) {
        throw new IllegalStateException();
    }

    abstract BigInteger inv(BigInteger a);

    abstract BigInteger mul(BigInteger a, BigInteger b);

    // EC
    // NIST
    @Deprecated
    public static final ECCurvep P192; // secp192r1 廃止
    public static final ECCurvep P224;
    public static final ECCurvep P256;
    public static final ECCurvep P384;
    public static final ECCurvep P521;

    public static final ECCurvep secp128r1; // SEC 2
    public static final ECCurvep secp128r2; // SEC 2
    public static final ECCurvep secp160k1; // SEC 2
    public static final ECCurvep secp160r1; // SEC 2
    public static final ECCurvep secp160r2; // SEC 2
    public static final ECCurvep secp192k1; // SEC 2
    public static final ECCurvep secp192r1;
    public static final ECCurvep secp224r1;
    public static final ECCurvep secp256r1;
    public static final ECCurvep secp256k1;
    public static final ECCurvep secp384r1;
    public static final ECCurvep secp521r1;

    @Deprecated
    public static final ECCurvet sect113r1; // 仮
    @Deprecated
    public static final ECCurvet sect163k1;
    public static final ECCurvet sect163r1;
    public static final ECCurvet sect163r2;
    @Deprecated
    public static final ECCurvet sect233k1;
    @Deprecated
    public static final ECCurvet sect233r1;
    public static final ECCurvet sect239k1;
    @Deprecated
    public static final ECCurvet sect283k1;
    @Deprecated
    public static final ECCurvet sect283r1;
    @Deprecated
    public static final ECCurvet sect409k1;
    @Deprecated
    public static final ECCurvet sect409r1;
    @Deprecated
    public static final ECCurvet sect571k1;
    @Deprecated
    public static final ECCurvet sect571r1;

    /**
     * K-163. FIPS 186-4. NIST SP 800-186 3.3.1.1.
     *
     * @deprecated
     */
    @Deprecated
    public static final ECCurvet K163; // sect163k1 廃止

    /**
     * B-163. FIPS 186-4. NIST SP 800-186 3.3.2.1.
     */
    @Deprecated
    public static final ECCurvet B163; // sect163r2

    /**
     * K-233. NIST SP 800-186 3.3.1.2.
     *
     * @deprecated
     */
    @Deprecated
    public static final ECCurvet K233; // sect233k1

    /**
     * B-233. NIST SP 800-186 3.3.2.2.
     *
     * @deprecated
     */
    @Deprecated
    public static final ECCurvet B233; // sect233r1

    /**
     * K-283. NIST SP 800-186 3.3.1.3.
     */
    @Deprecated
    public static final ECCurvet K283; // sect283k1
    @Deprecated
    public static final ECCurvet B283; // sect283r1
    @Deprecated
    public static final ECCurvet K409; // sect409k1
    @Deprecated
    public static final ECCurvet B409; // sect409r1
    @Deprecated
    public static final ECCurvet K571; // sect571k1
    @Deprecated
    public static final ECCurvet B571; // sect571r1

    // EdDSA / ECDH
//    public static Curve X25519;
//    public static Curve X448;
//    public static EdWards Ed25519;
//    public static EdWards Ed448;
    static {
        
        secp192r1 = P192 = new ECCurvep(new OBJECTIDENTIFIER("1.2.840.10045.3.1.1"),
                new BigInteger("fffffffffffffffffffffffffffffffeffffffffffffffff", 16), // p
                -3, // new BigInteger("fffffffffffffffffffffffffffffffefffffffffffffffc", 16), // a
                new BigInteger("64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1", 16), // b
                new BigInteger("188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012", 16), // Gx
                new BigInteger("07192b95ffc8da78631011ed6b24cdd573f977a11e794811", 16), // Gy
                new BigInteger("ffffffffffffffffffffffff99def836146bc9b1b4d22831", 16), // n
                1); // h
        secp256r1 = P256 = new ECCurvep(new OBJECTIDENTIFIER("1.2.840.10045.3.1.7"),
                new BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16), // p
                -3, // new BigInteger("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", 16), // a
                new BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16), // b
                new BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16), // Gx
                new BigInteger("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16), // Gy
                new BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16), // n
                1); // h
        sect163k1 = K163 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.1"),
                new BigInteger("0800000000000000000000000000000000000000c9", 16),
                1, // a
                BigInteger.ONE, // b
                new BigInteger("02fe13c0537bbc11acaa07d793de4e6d5e5c94eee8", 16), // Gx
                new BigInteger("0289070fb05d38ff58321f2e800536d538ccdaa3d9", 16), // Gy
                new BigInteger("04000000000000000000020108a2e0cc0d99f8a5ef", 16), // n
                2); // h
        sect163r1 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.2"),
                new BigInteger("0800000000000000000000000000000000000000c9", 16), // p
                new BigInteger("07B6882CAAEFA84F9554FF8428BD88E246D2782AE2", 16), // a
                new BigInteger("0713612DCDDCB40AAB946BDA29CA91F73AF958AFD9", 16), // b
                new BigInteger("0369979697AB43897789566789567F787A7876A654", 16),
                new BigInteger("00435EDB42EFAFB2989D51FEFCE3C80988F41FF883", 16),
                new BigInteger("03FFFFFFFFFFFFFFFFFFFF48AAB689C29CA710279B", 16),
                2);
        sect239k1 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.3"),
                new BigInteger("4000000000000000000040000000000000000000000000000000000000001", 16),
                0,
                BigInteger.ONE,
                new BigInteger("29A0B6A887A983E9730988A68727A8B2D126C44CC2CC7B2A6555193035DC", 16),
                new BigInteger("76310804F12E549BDB011C103089E73510ACB275FC312A5DC6B76553F0CA", 16),
                new BigInteger("2000000000000000000000000000005A79FEC67CB6E91F1C1DA800E478A5", 16),
                4);
        sect113r1 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.4"),
                new BigInteger("010000000000000000000000000201", 16),
                new BigInteger("003088250ca6e7c7fe649ce85820f7", 16),
                new BigInteger("00e8bee4d3e2260744188be0e9c723", 16),
                new BigInteger("009d73616f35f4ab1407d73562c10f", 16),
                new BigInteger("00a52830277958ee84d1315ed31886", 16),
                new BigInteger("0100000000000000d9ccec8a39e56f", 16),
                2);
        secp160r1 = new ECCurvep(new OBJECTIDENTIFIER("1.3.132.0.8"),
                new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFF", 16), // p
                -3, //new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFC",16),  // a
                new BigInteger("1C97BEFC54BD7A8B65ACF89F81D4D4ADC565FA45", 16), // b
                new BigInteger("4A96B5688EF573284664698968C38BB913CBFC82", 16), // Gx
                new BigInteger("23A628553168947D59DCC912042351377AC5FB32", 16), // Gy
                new BigInteger("0100000000000000000001F4C8F927AED3CA752257", 16), // n
                1); // h
        secp160k1 = new ECCurvep(new OBJECTIDENTIFIER("1.3.132.0.9"),
                new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFAC73", 16), // p
                BigInteger.ZERO, // a
                BigInteger.valueOf(7), // b
                new BigInteger("3B4C382CE37AA192A4019E763036F4F5DD4D7EBB", 16), // Gx
                new BigInteger("938CF935318FDCED6BC28286531733C3F03C4FEE", 16), // Gy
                new BigInteger("0100000000000000000001B8FA16DFAB9ACA16B6B3", 16), // n
                1); // h
        secp256k1 = new ECCurvep(new OBJECTIDENTIFIER("1.3.132.0.10"),
                new BigInteger("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16),
                BigInteger.ZERO,
                BigInteger.valueOf(7),
                new BigInteger("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 16),
                new BigInteger("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", 16),
                new BigInteger("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16),
                1);
        sect163r2 = B163 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.15"),
                new BigInteger("0800000000000000000000000000000000000000c9", 16), // p
                1, // a
                new BigInteger("020A601907B8C953CA1481EB10512F78744A3205FD", 16), // b
                new BigInteger("03F0EBA16286A2D57EA0991168D4994637E8343E36", 16), // Gx
                new BigInteger("00D51FBC6C71A0094FA2CDD545B11C5C0C797324F1", 16), // Gy
                new BigInteger("040000000000000000000292FE77E70C12A4234C33", 16), // n
                2);
        // どちらか正解?
/*
        B163 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.15"),
                BigInteger.ONE.shiftLeft(163).add(BigInteger.valueOf(0xc9)),
                BigInteger.ZERO,
                new BigInteger("020a601907b8c953ca1481eb10512f78744a3205fd", 16),
                new BigInteger("03f0eba16286a2d57ea0991168d4994637e8343e36", 16),
                new BigInteger("00d51fbc6c71a0094fa2cdd545b11c5c0c797324f1", 16),
                new BigInteger("5846006549323611672814742442876390689256843201587", 16), // order
                4);
         */
        sect283k1 = K283 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.16"),
                BigInteger.ONE.shiftLeft(283).add(BigInteger.valueOf(4096 + 128 + 32 + 1)),
                0,
                BigInteger.ONE,
                new BigInteger("0503213f78ca44883f1a3b8162f188e553cd265f23c1567a16876913b0c2ac2458492836", 16),
                new BigInteger("01ccda380f1c9e318d90f95d07e5426fe87e45c0e8184698e45962364e34116177dd2259", 16),
                new BigInteger("01ffffffffffffffffffffffffffffffffffe9ae2ed07577265dff7f94451e061e163c61", 16),
                4);
        sect283r1 = B283 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.17"),
                BigInteger.ONE.shiftLeft(283).add(BigInteger.valueOf(4096 + 128 + 32 + 1)),
                1,
                new BigInteger("027b680ac8b8596da5a4af8a19a0303fca97fd7645309fa2a581485af6263e313b79a2f5", 16),
                new BigInteger("05f939258db7dd90e1934f8c70b0dfec2eed25b8557eac9c80e2e198f8cdbecd86b12053", 16),
                new BigInteger("03676854fe24141cb98fe6d4b20d02b4516ff702350eddb0826779c813f0df45be8112f4", 16),
                new BigInteger("03ffffffffffffffffffffffffffffffffffef90399660fc938a90165b042a7cefadb307", 16),
                2);
        sect233k1 = K233 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.26"),
                new BigInteger("020000000000000000000000000000000000000004000000000000000001", 16),
                0,
                BigInteger.ONE,
                new BigInteger("017232ba853a7e731af129f22ff4149563a419c26bf50a4c9d6eefad6126", 16),
                new BigInteger("01db537dece819b7f70f555a67c427a8cd9bf18aeb9b56e0c11056fae6a3", 16),
                new BigInteger("8000000000000000000000000000069d5bb915bcd46efb1ad5f173abdf", 16),
                4);
        sect233r1 = B233 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.27"),
                new BigInteger("020000000000000000000000000000000000000004000000000000000001", 16),
                1,
                new BigInteger("0066647EDE6C332C7F8C0923BB58213B333B20E9CE4281FE115F7D8F90AD", 16),
                new BigInteger("00FAC9DFCBAC8313BB2139F1BB755FEF65BC391F8B36F8F8EB7371FD558B", 16),
                new BigInteger("01006A08A41903350678E58528BEBF8A0BEFF867A7CA36716F7E01F81052", 16),
                new BigInteger("01000000000000000000000000000013E974E72F8A6922031D2603CFE0D7", 16),
                2);
        secp128r1 = new ECCurvep(new OBJECTIDENTIFIER("1.3.132.0.28"),
                new BigInteger("FFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFF", 16), // p
                -3, // a
                new BigInteger("E87579C11079F43DD824993C2CEE5ED3", 16), // b
                new BigInteger("161FF7528B899B2D0C28607CA52C5B86", 16), // Gx
                new BigInteger("CF5AC8395BAFEB13C02DA292DDED7A83", 16), // Gy
                new BigInteger("FFFFFFFE0000000075A30D1B9038A115", 16), // n
                1); // h
        secp128r2 = new ECCurvep(new OBJECTIDENTIFIER("1.3.132.0.29"),
                new BigInteger("FFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFF", 16), // p
                -3, // a
                new BigInteger("E87579C11079F43DD824993C2CEE5ED3", 16), // b
                new BigInteger("161FF7528B899B2D0C28607CA52C5B86", 16), // Gx
                new BigInteger("CF5AC8395BAFEB13C02DA292DDED7A83", 16), // Gy
                new BigInteger("FFFFFFFE0000000075A30D1B9038A115", 16), // n
                1); // h
        secp160r2 = new ECCurvep(new OBJECTIDENTIFIER("1.3.132.0.30"),
                new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFAC73", 16), // p
                -3, //new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFAC70",16),  // a
                new BigInteger("1C97BEFC54BD7A8B65ACF89F81D4D4ADC565FA45", 16), // b
                new BigInteger("4A96B5688EF573284664698968C38BB913CBFC82", 16), // Gx
                new BigInteger("23A628553168947D59DCC912042351377AC5FB32", 16), // Gy
                new BigInteger("0100000000000000000001F4C8F927AED3CA752257", 16), // n
                1); // h
        secp192k1 = new ECCurvep(new OBJECTIDENTIFIER("1.3.132.0.31"),
                new BigInteger("fffffffffffffffffffffffffffffffffffffffeffffee37", 16),
                BigInteger.ZERO,
                BigInteger.valueOf(3),
                new BigInteger("db4ff10ec057e9ae26b07d0280b7f4341da5d1b1eae06c7d", 16),
                new BigInteger("9b2f2f6d9c5628a7844163d015be86344082aa88d95e2f9d", 16),
                new BigInteger("fffffffffffffffffffffffe26f2fc170f69466a74defd8d", 16),
                1);
        secp224r1 = P224 = new ECCurvep(new OBJECTIDENTIFIER("1.3.132.0.33"),
                new BigInteger("ffffffffffffffffffffffffffffffff000000000000000000000001", 16),
                -3,
                new BigInteger("b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4", 16),
                new BigInteger("b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21", 16),
                new BigInteger("bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34", 16),
                new BigInteger("ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d", 16),
                1);
        secp384r1 = P384 = new ECCurvep(new OBJECTIDENTIFIER("1.3.132.0.34"),
                new BigInteger("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", 16),
                -3,
                new BigInteger("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16),
                new BigInteger("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", 16),
                new BigInteger("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16),
                new BigInteger("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16),
                1);
        secp521r1 = P521 = new ECCurvep(new OBJECTIDENTIFIER("1.3.132.0.35"),
                new BigInteger("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16),
                -3, // a
                new BigInteger("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00", 16),
                new BigInteger("00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66", 16),
                new BigInteger("011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650", 16),
                new BigInteger("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 16),
                1);
        sect409k1 = K409 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.36"),
                BigInteger.ONE.shiftLeft(409).add(BigInteger.ONE.shiftLeft(87)).add(BigInteger.ONE),
                0,
                BigInteger.ONE,
                new BigInteger("060f05f658f49c1ad3ab1890f7184210efd0987e307c84c27accfb8f9f67cc2c460189eb5aaaa62ee222eb1b35540cfe9023746", 16),
                new BigInteger("1e369050b7c4e42acba1dacbf04299c3460782f918ea427e6325165e9ea10e3da5f6c42e9c55215aa9ca27a5863ec48d8e0286b", 16),
                new BigInteger("7ffffffffffffffffffffffffffffffffffffffffffffffffffe5f83b2d4ea20400ec4557d5ed3e3e7ca5b4b5c83b8e01e5fcf", 16),
                4);
        sect409r1 = B409 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.37"),
                BigInteger.ONE.shiftLeft(409).add(BigInteger.ONE.shiftLeft(87)).add(BigInteger.ONE),
                1,
                new BigInteger("0021a5c2c8ee9feb5c4b9a753b7b476b7fd6422ef1f3dd674761fa99d6ac27c8a9a197b272822f6cd57a55aa4f50ae317b13545f", 16),
                new BigInteger("015d4860d088ddb3496b0c6064756260441cde4af1771d4db01ffe5b34e59703dc255a868a1180515603aeab60794e54bb7996a7", 16),
                new BigInteger("0061b1cfab6be5f32bbfa78324ed106a7636b9c5a7bd198d0158aa4f5488d08f38514f1fdf4b4f40d2181b3681c364ba0273c706", 16),
                new BigInteger("010000000000000000000000000000000000000000000000000001e2aad6a612f33307be5fa47c3c9e052f838164cd37d9a21173", 16),
                2);
        sect571k1 = K571 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.38"),
                BigInteger.ONE.shiftLeft(571).add(BigInteger.valueOf(0x425)),
                0,
                BigInteger.ONE,
                new BigInteger("026eb7a859923fbc82189631f8103fe4ac9ca2970012d5d46024804801841ca44370958493b205e647da304db4ceb08cbbd1ba39494776fb988b47174dca88c7e2945283a01c8972", 16),
                new BigInteger("0349dc807f4fbf374f4aeade3bca95314dd58cec9f307a54ffc61efc006d8a2c9d4979c0ac44aea74fbebbb9f772aedcb620b01a7ba7af1b320430c8591984f601cd4c143ef1c7a3", 16),
                new BigInteger("020000000000000000000000000000000000000000000000000000000000000000000000131850e1f19a63e4b391a8db917f4138b630d84be5d639381e91deb45cfe778f637c1001", 16),
                4);
        sect571r1 = B571 = new ECCurvet(new OBJECTIDENTIFIER("1.3.132.0.39"),
                BigInteger.ONE.shiftLeft(571).add(BigInteger.valueOf(0x425)),
                1,
                new BigInteger("02f40e7e2221f295de297117b7f3d62f5c6a97ffcb8ceff1cd6ba8ce4a9a18ad84ffabbd8efa59332be7ad6756a66e294afd185a78ff12aa520e4de739baca0c7ffeff7f2955727a", 16),
                new BigInteger("0303001d34b856296c16c0d40d3cd7750a93d1d2955fa80aa5f40fc8db7b2abdbde53950f4c0d293cdd711a35b67fb1499ae60038614f1394abfa3b4c850d927e1e7769c8eec2d19", 16),
                new BigInteger("037bf27342da639b6dccfffeb73d69d78c6c27a6009cbbca1980f8533921e8a684423e43bab08a576291af8f461bb2a8b3531d2f0485c19b16e2f1516e23dd3c1a4827af1b8ac15b", 16),
                new BigInteger("03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe661ce18ff55987308059b186823851ec7dd9ca1161de93d5174d66e8382e9bb2fe84e47", 16),
                2);
        OBSOLO_LIST.add(P192);
        OBSOLO_LIST.add(K163);
        OBSOLO_LIST.add(sect163r1);
        OBSOLO_LIST.add(sect239k1);
        OBSOLO_LIST.add(sect113r1);
        OBSOLO_LIST.add(secp160r1);
        OBSOLO_LIST.add(secp160k1);
        OBSOLO_LIST.add(B163);
        OBSOLO_LIST.add(K283);
        OBSOLO_LIST.add(B283);
        OBSOLO_LIST.add(K233);
        OBSOLO_LIST.add(B233);
        OBSOLO_LIST.add(secp128r1);
        OBSOLO_LIST.add(secp128r2);
        OBSOLO_LIST.add(secp160r2);
        OBSOLO_LIST.add(secp192k1);
        OBSOLO_LIST.add(P224);
        OBSOLO_LIST.add(secp256k1);
        OBSOLO_LIST.add(K409);
        OBSOLO_LIST.add(B409);
        OBSOLO_LIST.add(K571);
        OBSOLO_LIST.add(B571);
        LIST.add(P256);
        LIST.add(P384);
        LIST.add(P521);

        ALL.addAll(LIST);
        ALL.addAll(OBSOLO_LIST);
        for (EllipticCurve crv : ALL) {
            OIDMAP.put(crv.getOID().getValue(), crv);
            CODEMAP.put(crv.getOID().getValue(), crv);
        }
        CODEMAP.put("P-192", P192);
        CODEMAP.put("P-224", P224);
        CODEMAP.put("P-256", P256);
        CODEMAP.put("P-384", P384);
        CODEMAP.put("P-521", P521);
        CODEMAP.put("nistk163", K163);
        CODEMAP.put("nistp192", P192);
        CODEMAP.put("nistp224", P224);
        CODEMAP.put("nistk233", K233);
        CODEMAP.put("nistb233", B233);
        CODEMAP.put("nistk283", K283);
        CODEMAP.put("nistp256", P256);
        CODEMAP.put("nistp384", P384);
        CODEMAP.put("nistk409", K409);
        CODEMAP.put("nistb409", B409);
        CODEMAP.put("nistp521", P521);
        CODEMAP.put("nistt571", K571); // RFC 誤字対応
        CODEMAP.put("nistk571", K571);
        CODEMAP.put("nistb571", B571);
        CODEMAP.put("sect163k1", sect163k1);
        CODEMAP.put("secp192r1", secp192r1);
        CODEMAP.put("secp224r1", secp224r1);
        CODEMAP.put("sect233k1", sect233k1);
        CODEMAP.put("sect233r1", sect233r1);
        CODEMAP.put("secp256r1", secp256r1);
        CODEMAP.put("sect283k1", sect283k1);
        CODEMAP.put("secp384r1", secp384r1);
        CODEMAP.put("sect409k1", sect409k1);
        CODEMAP.put("sect409r1", sect409r1);
        CODEMAP.put("secp521r1", secp521r1);
        CODEMAP.put("sect571k1", sect571k1);
        CODEMAP.put("sect571r1", sect571k1);
        CODEMAP.put("secp256k1", secp256k1);
    }

    public static ECCurve OID(OBJECTIDENTIFIER oid) {
        return (ECCurve)OIDMAP.get(oid.getValue());
    }

    public static ECCurve CODE(String code) {
        return (ECCurve)CODEMAP.get(code);
    }
    
    public static ECCurve find(ECCurve ec) {
        for (EllipticCurve c : ALL) {
            if (c.equals(ec)) {
                return (ECCurve)c;
            }
        }
        return ec;
    }
}
