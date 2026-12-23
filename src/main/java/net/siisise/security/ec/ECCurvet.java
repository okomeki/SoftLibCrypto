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
import net.siisise.block.ReadableBlock;
import net.siisise.ietf.pkcs1.PKCS1;
import net.siisise.iso.asn1.tag.OBJECTIDENTIFIER;
import net.siisise.security.math.BIGF;

/**
 * SEC 1 2.2.2 F_2^m 上のバイナリな楕円曲線
 * B系
 * y^2 + xy = x^3 + ax^2 + b
 *
 * @param <P> ECPoint型
 */
public class ECCurvet<P extends ECCurvet.ECPointt> extends Curvet<P> implements ECCurve {

    static final BigInteger THREE = BigInteger.valueOf(3);

    public final ECPointt NULL = new ECPointt(BigInteger.ZERO, BigInteger.ONE) {
        /**
         * 1. O + O = O 2. (x,y) + O = O + (x, y) = (x, y)
         */
        @Override
        public ECPointt add(ECPointt a) {
            return a;
        }
    };

    public class ECPointt extends Pointt implements ECPoint<ECPointt> {

        ECPointt(BigInteger x, BigInteger y) {
            super(x, y);
        }

        ECPointt(BigInteger x, BigInteger y, BigInteger z) {
            super(x, y, z);
        }

        /**
         * n倍
         *
         * @param n 倍数
         * @return 倍座標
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
            BigInteger x1 = mul(x, q.z);
            BigInteger x2 = mul(q.x, z);
            BigInteger y1 = mul(y, q.z);
            BigInteger y2 = mul(q.y, z);

            if (x1.equals(x2)) {
                // 5.
                return y1.equals(y2) ? x2() : NULL;
            }

            BigInteger zd = mul(z, q.z);

            // 4. 2点が異なる場合
            // x3 = λ^2 + λ + x_1 + x_2 + a
            // y3 = λ(x1 + x3) + x3 + y1
            BigInteger xa = sub(x1, x2);
            BigInteger xa2 = pow(xa, BigInteger.TWO);
            BigInteger ya = sub(y1, y2);
            BigInteger ya2 = pow(ya, BigInteger.TWO);
            BigInteger xyd = mul(xa, ya);

            BigInteger aps = add(mul(a, zd), xa);
            BigInteger apsx2 = mul(aps, xa2);
            BigInteger x3x1s = mul(add(xyd, ya2), zd);
            BigInteger x3 = mul(add(x3x1s, apsx2), xa);
            BigInteger y3 = add(mul(ya, x3x1s), mul(xa, add(mul(xyd, add(aps, x1)), mul(xa2, y1))), x3);
            BigInteger zz = mul(xa2, mul(xa, zd)); //gf.mul(zd, xdb2);

            return new ECPointt(x3, y3, zz);
        }

        /**
         * 2倍.
         * 高速演算
         *
         * @return 倍値
         */
        ECPointt x2() {

            BigInteger xx = mul(x, x);
            BigInteger xz = mul(x, z);
            BigInteger xz2 = pow(xz, BigInteger.TWO);
            BigInteger xz3 = pow(xz, THREE);

            BigInteger rx = add(xx, mul(y, z));

            BigInteger x2 = add(mul(rx, add(rx, xz)), mul(a, xz2));
            BigInteger x3 = mul(x2, xz);

            BigInteger y3 = add(mul(add(mul(xx, xx), x2), xz), mul(rx, x2));

            return new ECPointt(x3, y3, xz3);
        }

        @Override
        void reset() {
            if (!z.equals(BigInteger.ONE)) {
                BigInteger inv = gf.inv(z);
                x = mul(x, inv);
                y = mul(y, inv);
                z = BigInteger.ONE;
            }
        }

        BigInteger add(BigInteger a, BigInteger... b) {
            for (BigInteger bb : b) {
                a = gf.add(a, bb);
            }
            return a;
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

    /**
     * 
     * @param x
     * @param yf 奇数フラグ
     * @return 
     */
    @Override
    public P toPoint(BigInteger x, boolean yf) {
        if (BigInteger.ZERO.equals(x)) {
            int m = n.bitLength();
            BigInteger s = BigInteger.ONE.shiftLeft(m);
            return toPoint(x, gf.pow(b,s));
        }
        
        BigInteger y;
        throw new UnsupportedOperationException("まだない");
    }

    /**
     * バイナリから座標変換.
     * ECCurvep と同じかも
     *
     * @param code
     * @return 座標Point
     */
    @Override
    public P toPoint(byte[] code) {
        ReadableBlock c = ReadableBlock.wrap(code);
        int type = c.read();
        int csize = c.size();
        int qlen = (p.bitLength() + 7) / 8;
        byte[] tmp = new byte[qlen];
        switch (type) {
            case 0: // ZERO
                if (csize == 0) {
                    return toPoint(BigInteger.ZERO, BigInteger.ZERO);
                }
                break;
            case 2:
                if (csize == qlen) {
                    c.read(tmp);
                    BigInteger x = PKCS1.OS2IP(tmp);
                    return toPoint(x, false);
                }
                break;
            case 3:
                if (csize == qlen) {
                    c.read(tmp);
                    BigInteger x = PKCS1.OS2IP(tmp);
                    return toPoint(x, true);
                }
                break;
            case 4:
                if (csize == 2 * qlen) {
                    c.read(tmp);
                    BigInteger x = PKCS1.OS2IP(tmp);
                    c.read(tmp);
                    BigInteger y = PKCS1.OS2IP(tmp);
                    return toPoint(x, y);
                }
                break;
            default:
                break;
        }
        throw new IllegalStateException();
    }

    @Override
    public ECPointt getG() {
        return G;
    }

    @Override
    public ECPointt xG(BigInteger n) {
        return G.x(n);
    }

    BigInteger add(BigInteger a, BigInteger... b) {
        for (BigInteger bb : b) {
            a = gf.add(a, bb);
        }
        return a;
    }

    BigInteger sub(BigInteger a, BigInteger b) {
        return gf.add(a, b);
    }

    @Override
    BigInteger mul(BigInteger a, BigInteger b) {
        return gf.mul(a, b);
    }

    BigInteger pow(BigInteger a, BigInteger n) {
        return gf.pow(a, n);
    }
    
    BigInteger inv(BigInteger a) {
        return gf.inv(a);
    }

}
