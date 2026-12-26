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
import net.siisise.ietf.pkcs5.PBKDF;
import net.siisise.lang.Bin;
import net.siisise.security.block.Blowfish;
import net.siisise.security.digest.SHA512;

/**
 * OpenSSH bcrypt-pbkdf2
 * MCF ではない方
 */
public class BCryptPBKDF implements PBKDF {

    private static final int[] CTEXT = Bin.btoi("OxychromaticBlowfishSwatDynamite".getBytes(StandardCharsets.UTF_8));

    int rounds = 12;
    byte[] salt;
    int len;

    /**
     * init
     * @param salt salt
     * @param rounds cost かもしれない
     * @param len 23くらい?
     */
    public void init(byte[] salt, int rounds, int len) {
        init(salt, rounds);
        if (len <= 0) {
            throw new IllegalStateException();
        }
        this.len = len;
    }

    @Override
    public void init(byte[] salt, int rounds) {
        if (rounds < 1 || salt == null || salt.length == 0) {
            throw new IllegalStateException();
        }
        this.rounds = rounds;
        this.salt = salt.clone();
    }

    @Override
    public byte[] kdf(byte[] password) {
        return pbkdf(password, salt, rounds, len);
    }

    @Override
    public byte[] kdf(byte[] password, int dkLen) {
        return pbkdf(password, salt, rounds, dkLen);
    }

    /**
     * bcrypt pbkdf 主処理.
     * @param password password
     * @param salt salt
     * @param c rounds
     * @param dkLen 出力長 byte
     * @return 
     */
    @Override
    public byte[] pbkdf(byte[] password, byte[] salt, int c, int dkLen) {
        if (password == null || password.length == 0) {
            return null;
        }
        if (dkLen > 1024 || dkLen < 1) {
            throw new IllegalStateException();
        }
        SHA512 sha = new SHA512();
        int[] ipass = Bin.btoi(sha.digest(password)); // Blowfish.intLoop(Hpass);
        
        byte[] gen = new byte[dkLen];
        int gl = (dkLen + 31) / 32;
        int lp = (dkLen + gl - 1) / gl; //32; //(len + gl - 1) / gl;

        for (int count = 0; count < gl; count++) {
            int[] out = new int[CTEXT.length];
            sha.update(salt);
            byte[] u = Bin.toByte(count + 1);
            for (int i = 1; i <= c; i++) {
                byte[] Hsalt = sha.digest(u);
                int[] H = hash(ipass, Hsalt);
                Bin.xorl(out, H); 
                u = Bin.litob(H);
            }
            int max = dkLen;
            byte[] lout = Bin.litob(out);
            lp = Math.min(lp, max);
            for (int i = 0; i < lp; i++) {
                int dest = i * gl + count;
                if (dest >= dkLen) {
                    break;
                }
                gen[dest] = lout[i];
                max--;
            }
        }
        return gen;
    }

    /**
     * bcrypt_hash.
     * @param key SHA512(password)
     * @param hsalt SHA512(salt | count)
     * @return 
     */
    int[] hash(int[] key, byte[] hsalt) {

        int[] isalt = Bin.btoi(hsalt); //Blowfish.intLoop(hsalt); // 64bit の倍数にする

        Blowfish fish = new Blowfish();
        
        fish.initCipher();
        fish.expandKey(isalt, key);

        for (int i = 0; i < 64; i++) {
            fish.expandKey(isalt);
            fish.expandKey(key);
        }
        // initBCryptPBKDF ここまで

        int[] cdata = CTEXT;
        for (int i = 0; i < 64; i++) {
            cdata = fish.encrypt(cdata);
        }
        
        return cdata;
    }
}
