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

import java.math.BigInteger;
import net.siisise.bind.Rebind;
import net.siisise.lang.Bin;

/**
 * Little Endian.
 */
public class LEFormat extends P1363Format {
    
    /**
     * 
     * @param blen bit length
     */
    LEFormat(int blen) {
        super(blen);
    }

    @Override
    public byte[] numberFormat(Number num) {
        if (!(num instanceof BigInteger)) {
            num = Rebind.valueOf(num, BigInteger.class);
        }
        return Bin.bitolb((BigInteger)num, bsize);
    }
}
