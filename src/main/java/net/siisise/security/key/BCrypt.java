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
import java.util.Arrays;
import net.siisise.lang.Bin;
import net.siisise.security.block.Blowfish;

/**
 * MCF
 */
public class BCrypt implements KDF {

    private static final int[] CTEXT = Bin.btoi("OrpheanBeholderScryDoubt".getBytes(StandardCharsets.UTF_8));
    public static final String PBKDF_CTEXT = "OxychromaticBlowfishSwatDynamite";
    int[] ctext;
    int cost = 12;
    byte[] salt;
    int len = 23;
    
    public BCrypt(int cost) {
        this.cost = cost;
        ctext = CTEXT;
    }
    
    public void setC(String txt) {
        ctext = Bin.btoi(txt.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * 
     * @param cost 4 to 31
     * @param salt 128bit ?
     * @param len 23くらい?
     */
    public void init(int cost, byte[] salt, int len) {
        this.cost = cost;
        this.salt = salt.clone();
        this.len = len;
    }

    /**
     * UTF-8
     */
    @Override
    public byte[] kdf(byte[] password) {
        return kdf(password, len);
    }

    /**
     * MCF の出力長 23 byte
     * @param password
     * @param len 23 最大 24 25以降は独自拡張
     * @return 
     */
    @Override
    public byte[] kdf(byte[] password, int len) {
        
        Blowfish fish = eksBlowfishSetup(cost, salt, password);
        int[] itext = ctext;
            for (int i = 0; i < 64; i++) {
                itext = fish.encrypt(itext);
            }
        return Arrays.copyOf(Bin.itob(itext), len);
    }
    
    /**
     * Expensive Key Schedule
     * @param cost 4 to 31 rounds = 2^cost
     * @param salt 128bit
     * @param password max 72
     * @return 
     */
    Blowfish eksBlowfishSetup(int cost, byte[] salt, byte[] password) {
        Blowfish fish = new Blowfish();
        byte[] passz = Arrays.copyOf(password, password.length + 1);
        
        if (cost < 4) {
            cost = 4;
        }
        if (cost > 31) {
            throw new IllegalStateException();
        }
//        long rounds = 1L << cost;

        fish.initBcryptEks(cost, salt, passz);
        return fish;
    }
    
}
