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
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Map;
import net.siisise.bind.Rebind;
import net.siisise.bind.format.TypeFormat;
import net.siisise.ietf.pkcs1.PKCS1;
import net.siisise.io.PacketA;

/**
 * IEEE P1363.
 * Big Endian.
 */
public class P1363Format implements TypeFormat<byte[]> {

    /**
     * バイト長
     */
    int bsize;

    /**
     * 
     * @param blen ビット長
     */
    public P1363Format(int blen) {
        bsize = (blen + 7) / 8;
    }

    @Override
    public byte[] nullFormat() {
        return null;
    }

    @Override
    public byte[] booleanFormat(boolean bool) {
        return bool ? new byte[] { 1 } : new byte[] { 0 };
    }

    @Override
    public byte[] numberFormat(Number num) {
        if (!(num instanceof BigInteger)) {
            num = Rebind.valueOf(num, BigInteger.class);
        }
        return PKCS1.I2OSP((BigInteger)num, bsize);
    }

    @Override
    public byte[] byteArrayFormat(byte[] array) {
        return array.clone();
    }

    @Override
    public byte[] stringFormat(String str) {
        return str.getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public byte[] mapFormat(Map map) {
        PacketA pac = new PacketA();
        Map<?, Object> m = map;
        Collection<Object> v = m.values();
        Object[] s = v.stream().map(n -> Rebind.valueOf(n, this)).toArray();
        for (Object bin : s) {
            pac.dwrite((byte[])bin);
        }
        return pac.toByteArray();
    }

    @Override
    public byte[] collectionFormat(Collection col) {
        Collection<Object> v = col;
        PacketA tmp = new PacketA();
        Object[] s = v.stream().map(n -> Rebind.valueOf(n, this)).toArray();
        for (Object item : s) {
            tmp.dwrite((byte[]) item);
        }
        return tmp.toByteArray();
    }

}
