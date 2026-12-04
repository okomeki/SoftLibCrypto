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
import net.siisise.iso.asn1.tag.OBJECTIDENTIFIER;

/**
 * Fp な曲線.
 * generator
 */
abstract class Curvep<P extends Curvep.Pointp> extends EllipticCurve {

    public class Pointp extends Point {

        Pointp(BigInteger x, BigInteger y) {
            super(x, y);
        }

        Pointp(BigInteger x, BigInteger y, BigInteger z) {
            super(x, y, z);
        }

        protected final BigInteger add(BigInteger a, BigInteger... b) {
            for (BigInteger i : b) {
                a = a.add(i);
            }
            return a.mod(p);
        }
    }
    /**
     * 始点
     */
    public final P G;

    /**
     * 既存の楕円曲線.
     * @param oid OBJECTIDENTIFIER
     * @param p
     * @param Gx generator 始点 x
     * @param Gy generator 始点 y
     * @param order
     * @param h
     */
    Curvep(OBJECTIDENTIFIER oid, BigInteger p, BigInteger Gx, BigInteger Gy, BigInteger order, int h) {
        super(oid, p, order, h);
        G = toPoint(Gx, Gy);
    }

    /**
     * 楕円曲線.
     * @param p
     * @param Gx generator 始点 x
     * @param Gy generator 始点 y
     * @param order
     * @param h 
     */
    Curvep(BigInteger p, BigInteger Gx, BigInteger Gy, BigInteger order, int h) {
        super(p, order, h);
        G = toPoint(Gx, Gy);
    }

    public P getG() {
        return G;
    }

    @Override
    public P toPoint(BigInteger x, BigInteger y) {
        return (P) new Pointp(x, y);
    }

    @Override
    final BigInteger inv(BigInteger a) {
        return a.modInverse(p);
    }

    protected final BigInteger add(BigInteger a, BigInteger... b) {
        for (BigInteger i : b) {
            a = a.add(i);
        }
        return a.mod(p);
    }

    protected final BigInteger sub(BigInteger a, BigInteger b) {
        return a.add(p).subtract(b).mod(p);
    }

    @Override
    protected final BigInteger mul(BigInteger a, BigInteger b) {
        return a.multiply(b).mod(p);
    }

    protected final BigInteger pow(BigInteger a, BigInteger b) {
        return a.modPow(b, p);
    }

    protected final BigInteger pow(BigInteger a, long b) {
        return pow(a, BigInteger.valueOf(b));
    }

    protected final BigInteger div(BigInteger a, BigInteger b) {
        return a.multiply(b.modInverse(p)).mod(p);
    }

}
