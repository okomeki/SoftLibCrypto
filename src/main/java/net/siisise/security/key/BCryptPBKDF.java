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
package net.siisise.security.key;

import java.nio.charset.StandardCharsets;
import net.siisise.lang.Bin;
import net.siisise.security.block.Blowfish;
import net.siisise.security.digest.SHA512;

/**
 * OpenSSH bcrypt-pbkdf2
 * MCF ではない方
 */
public class BCryptPBKDF implements KDF {

    private static final int[] CTEXT = Bin.btoi("OxychromaticBlowfishSwatDynamite".getBytes(StandardCharsets.UTF_8));

    int rounds = 12;
    byte[] salt;
    int len;

    /**
     * 
     * @param rounds cost かもしれない
     * @param salt
     * @param len 23くらい?
     */
    public void init(int rounds, byte[] salt, int len) {
        if (rounds < 1 || len <= 0 || salt == null || salt.length == 0) {
            throw new IllegalStateException();
        }
        this.rounds = rounds;
        this.salt = salt.clone();
        this.len = len;
    }

    @Override
    public byte[] kdf(byte[] password) {
        return kdf(password, len);
    }

    /**
     * bcrypt pbkdf 主処理.
     * @param password password
     * @param len 出力長 byte
     * @return 
     */
    @Override
    public byte[] kdf(byte[] password, int len) {
        if (password == null || password.length == 0) {
            return null;
        }
        if (len > 1024 || len < 1) {
            throw new IllegalStateException();
        }
        SHA512 sha = new SHA512();
        //sha.update(Bin.itob(new int[]{password.length}));
        byte[] Hpass = sha.digest(password);
//        System.out.println("Hpass: " + Bin.toHex(Hpass));
        
        byte[] gen = new byte[len];
        int gl = (len + 31) / 32;
        int lp = (len + gl - 1) / gl; //32; //(len + gl - 1) / gl;
        System.out.println("len:ブロック長gl:ブロック数lp = " + len + ":" + gl + ":" + lp);

        for (int count = 0; count < gl; count++) {
            //sha.update(Bin.itob(new int[]{salt.length}));
            sha.update(salt);
//            System.out.println(Bin.toHex(Bin.lito));
            byte[] Hsalt = sha.digest(Bin.itob(new int[]{count + 1}));
            byte[] u = hash(Hpass, Hsalt);
            byte[] out = u;
            for (int i = 2; i <= rounds; i++) {
                Hsalt = sha.digest(u);
                u = hash(Hpass, Hsalt);
                Bin.xorl(out, u); 
            }
            System.out.println(Bin.toHex(out));
            int max = len;
            System.out.println("max:" + max);
            lp = Math.min(lp, max);
            System.out.println("lp :" + lp);
            for (int i = 0; i < lp; i++) {
                int dest = i * gl + count;
                if (dest >= len) {
                    break;
                }
                System.out.print(" " + dest);
                gen[dest] = out[i];
                max--;
            }
            System.out.println();
        }
        return gen;
    }

    /**
     * bcrypt_hash.
     * @param hpass SHA512(password)
     * @param hsalt SHA512(salt | count)
     * @return 
     */
    public byte[] hash(byte[] hpass, byte[] hsalt) {

        Blowfish fish = new Blowfish();
        
//        fish.initBCryptPBKDFEks(hsalt, hpass);
        fish.initCipher();
//        fish.init(CTEXT);
        fish.expandKey(hsalt, hpass);

        for (int i = 0; i < 64; i++) {
            fish.expandKey(hsalt);
            fish.expandKey(hpass);
        }
        // initBCryptPBKDF ここまで

        int[] cdata = CTEXT.clone();
        for (int i = 0; i < 64; i++) {
            cdata = fish.encrypt(cdata);
        }
        
        return Bin.litob(cdata);
    }
    
    Blowfish eks(int cost, byte[] hsalt, byte[] hpass) {
        Blowfish fish = new Blowfish();
        
        fish.initCipher();
        fish.initBcryptEks(cost, hsalt, hpass);
        fish.expandKey(hsalt, hpass);
        
        
        for (int i = 0; i < 64; i++) {
            fish.expandKey(hsalt);
            fish.expandKey(hpass);
        }
        return fish;
    }
    
}
