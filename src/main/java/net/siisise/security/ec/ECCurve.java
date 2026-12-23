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
 * ECC 楕円曲線
 */
public interface ECCurve {

    BigInteger getP();
    int getPlen();
    int getPBlen();

    /**
     * order相当.
     * @return order N
     */
    BigInteger getN();

    /**
     * 生成元.
     * @return G 生成元
     */
    EllipticCurve.ECPoint getG();

    EllipticCurve.ECPoint toPoint(BigInteger x, BigInteger y);
    /**
     * 省略形式から座標を復元.
     * @param x x座標
     * @param yf yフラグ
     * @return 
     */
    EllipticCurve.ECPoint toPoint(BigInteger x, boolean yf);
    
    EllipticCurve.ECPoint toPoint(byte[] xy);

    /**
     * 初期座標のn倍.
     * 公開鍵座標の計算に使用したり
     * @param n 倍数
     * @return 初期座標Gのn倍
     */
    EllipticCurve.ECPoint xG(BigInteger n);

    public OBJECTIDENTIFIER getOID();
    
}
