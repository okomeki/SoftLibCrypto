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
package net.siisise.security.ec;

import java.math.BigInteger;
import net.siisise.ietf.pkcs1.PKCS1;
import net.siisise.io.PacketA;
import net.siisise.iso.asn1.tag.OBJECTIDENTIFIER;
import net.siisise.security.math.BIGF;

/**
 * SEC 1 2.2.2 F_2^m 上のバイナリな楕円曲線
 * B系
 * y^2 + xy = x^3 + ax^2 + b
 *
 * @param <P>
 */
public class ECCurvet<P extends ECCurvet.ECPointt> extends Curvet<P> implements ECCurve {

    static final BigInteger THREE = BigInteger.valueOf(3);

    public final ECPointt NULL = new ECPointt(BigInteger.ZERO, BigInteger.ONE) {
        @Override
        /**
         * 1. O + O = O 2. (x,y) + O = O + (x, y) = (x, y)
         */
        public ECPointt add(ECPointt a) {
            return a;
        }
    };

    public class ECPointt extends Pointt implements ECPoint<ECPointt> {

        public ECPointt(BigInteger x, BigInteger y) {
            super(x, y);
        }

        public ECPointt(BigInteger x, BigInteger y, BigInteger z) {
            super(x, y, z);
        }

        @Override
        public byte[] encXY() {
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

        @Override
        public byte[] encX() {
            reset();
            int qlen = (p.bitLength() + 7) / 8;
            return PKCS1.I2OSP(x, qlen);
        }

        @Override
        public byte[] encY() {
            reset();
            int qlen = (p.bitLength() + 7) / 8;
            return PKCS1.I2OSP(y, qlen);
        }

        /**
         * n倍
         *
         * @param n
         * @return
         */
        @Override
        public P x(BigInteger n) {
            ECPointt r = NULL;
            ECPointt V = this;
            int l = n.bitLength();
            for (int i = 0; i < l; i++) {
                if (n.testBit(i)) {
                    r = r.add(V);
                }
                V = V.x2(); // add *= 2
            }
            return (P) r;
        }

        /**
         * SEC 1 2.2.2. F_2^m 上の楕円曲線 加法規則 SP 800-186 A.2.
         *
         * @param q
         * @return
         */
        @Override
        public ECPointt add(ECPointt q) {
            // 1. 2.
            if (q.equals(NULL)) { // 2. (x, y) + O = O + (x, y) = (x, y)
                return this;
            }
            // 3.
            BigInteger x1 = gf.mul(x, q.z);
            BigInteger x2 = gf.mul(q.x, z);
            BigInteger y1 = gf.mul(y, q.z);
            BigInteger y2 = gf.mul(q.y, z);
            if (x1.equals(x2)) {
                // 5.
                return y1.equals(y2) ? x2() : NULL;
            }

            BigInteger zd = gf.mul(z, q.z);

            // 4. 2点が異なる場合
            // x3 = λ^2 + λ + x_1 + x_2 + a
            // y3 = λ(x1 + x3) + x3 + y1
            BigInteger xa = gf.add(x1, x2);
            BigInteger xa2 = gf.mul(xa, xa);
            BigInteger ya = gf.add(y1, y2);
            BigInteger xya = gf.add(xa, ya);
            BigInteger xyd = gf.mul(xa, ya);

            BigInteger aps = gf.add(gf.mul(a, zd), xa);
            BigInteger apsx2 = gf.mul(aps, xa2);
            BigInteger xyys = gf.mul(xya, ya);
            BigInteger x3x1s = gf.mul(xyys, zd);
            BigInteger x3 = gf.mul(gf.add(x3x1s, apsx2), xa);
            BigInteger y3 = gf.add(gf.mul(ya, x3x1s), gf.mul(xa, gf.add(gf.mul(xyd, gf.add(aps, x1)), gf.mul(xa2, y1))), x3);
            BigInteger zz = gf.mul(xa2, gf.mul(xa, zd)); //gf.mul(zd, xdb2);

            return new ECPointt(x3, y3, zz);
        }

        /**
         * 2倍.
         * 高速演算
         *
         * @return 倍値
         */
        ECPointt x2() {

            BigInteger xx = gf.mul(x, x);
            BigInteger xz = gf.mul(x, z);
            BigInteger xz2 = gf.pow(xz, BigInteger.TWO);
            BigInteger xz3 = gf.pow(xz, THREE);

            BigInteger rx = gf.add(xx, gf.mul(y, z));

            BigInteger x2 = gf.add(gf.mul(rx, rx), gf.mul(rx, xz), gf.mul(a, xz2));
            BigInteger x3 = gf.mul(x2, xz);

            BigInteger y3 = gf.add(gf.mul(gf.mul(xx, xx), xz), gf.mul(gf.add(rx, xz), x2));

            return new ECPointt(x3, y3, xz3);
        }

        @Override
        void reset() {
            if (!z.equals(BigInteger.ONE)) {
                BigInteger inv = gf.inv(z);
                x = gf.mul(x, inv);
                y = gf.mul(y, inv);
                z = BigInteger.ONE;
            }
        }
    }

    public final BigInteger a;
    public final BigInteger b;
    // long[l]
//    int l;
    private final BIGF gf;
    private final ECPointt G;

    /**
     * ランダム曲線 h = 2 Koblitz曲線 a = 1 の場合は h = 2 a = 0 の場合は h = 4
     *
     * @param oid OBJECTIDENTIFIER
     * @param p 多項式 f(z) 有限体のサイズ
     * @param a coefficient a 係数
     * @param b coefficient b
     * @param gx generator x 生成元
     * @param gy generator y 生成元
     * @param n order 位数
     * @param h cofactor &lt;= 4
     */
    public ECCurvet(OBJECTIDENTIFIER oid, BigInteger p, int a, BigInteger b, BigInteger gx, BigInteger gy, BigInteger n, int h) {
        super(oid, p, n, h);
        this.a = BigInteger.valueOf(a);
        this.b = b;
//        l = (p.bitLength() + 63) / 64;
        gf = new BIGF(p);
        G = toPoint(gx, gy);
    }

    public ECCurvet(OBJECTIDENTIFIER oid, BigInteger p, BigInteger a, BigInteger b, BigInteger gx, BigInteger gy, BigInteger n, int h) {
        super(oid, p, n, h);
        this.a = a;
        this.b = b;
//        l = (p.bitLength() + 63) / 64;
        gf = new BIGF(p);
        G = toPoint(gx, gy);
    }

    public ECCurvet(BigInteger p, BigInteger a, BigInteger b, BigInteger gx, BigInteger gy, BigInteger n, int h) {
        super(p, n, h);
        this.a = a;
        this.b = b;
        gf = new BIGF(p);
        G = toPoint(gx, gy);
    }

    @Override
    public P toPoint(BigInteger x, BigInteger y) {
        return (P) new ECPointt(x, y);
    }

    @Override
    public ECPointt getG() {
        return G;
    }

    @Override
    public ECPointt xG(BigInteger n) {
        return G.x(n);
    }

}
