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
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 *
 * @author okome
 */
public class BCryptPBKDFTest {
    
    public BCryptPBKDFTest() {
    }
    
    @BeforeAll
    public static void setUpClass() {
    }
    
    @AfterAll
    public static void tearDownClass() {
    }
    
    @BeforeEach
    public void setUp() {
    }
    
    @AfterEach
    public void tearDown() {
    }

    /**
     * Test of init method, of class BCryptPBKDF.
     */
    @Test
    public void testkdf32_1() {
        System.out.println("bcrypt_pbkdf 32 1");
        byte[] password = "password".getBytes(StandardCharsets.UTF_8);
        byte[] salt = "salt".getBytes(StandardCharsets.UTF_8);
        byte[] expResult = Bin.toByteArray("7af41469e52860da49debfaa6a4e12a2cb857b907b2bb20d2902a9ccd424adb1");
        BCryptPBKDF kdf = new BCryptPBKDF();
        kdf.init(1, salt, 32);
        byte[] result = kdf.kdf(password);

        System.out.println(Bin.toHex(expResult));
        System.out.println(Bin.toHex(result));
        assertArrayEquals(expResult, result);
    }

    /**
     * Test of init method, of class BCryptPBKDF.
     */
    @Test
    public void testkdf32_100() {
        System.out.println("bcrypt_pbkdf 32 100");
        byte[] password = "password".getBytes(StandardCharsets.UTF_8);
        byte[] salt = "salt".getBytes(StandardCharsets.UTF_8);
        byte[] expResult = Bin.toByteArray("571c71bdf23557f9e7990f48fb1a2d3a6ebd03d01a3e12a7f70b8503c9f9be38");
        BCryptPBKDF kdf = new BCryptPBKDF();
        kdf.init(100, salt, 32);
        byte[] result = kdf.kdf(password);
        
        System.out.println(Bin.toHex(expResult));
        System.out.println(Bin.toHex(result));
        assertArrayEquals(expResult, result);
    }

    /**
     * Test of init method, of class BCryptPBKDF.
     */
    @Test
    public void testkdf48_4() {
        System.out.println("bcrypt_pbkdf 48 4");
        byte[] password = "password".getBytes(StandardCharsets.UTF_8);
        byte[] salt = "salt".getBytes(StandardCharsets.UTF_8);
        byte[] expResult = Bin.toByteArray("5ba4bfc60c7ac272931458407f4c1c4936ea356c55125c5a279b791d65bf9842d49d7e1b572a9052715ebfa9421e7e94");
        BCryptPBKDF kdf = new BCryptPBKDF();
        kdf.init(4, salt, 48);
        byte[] result = kdf.kdf(password);
        
        System.out.println(Bin.toHex(expResult));
        System.out.println(Bin.toHex(result));
        assertArrayEquals(expResult, result);
    }

    /**
     * Test of init method, of class BCryptPBKDF.
     */
    @Test
    public void testkdf64_4() {
        System.out.println("bcrypt_pbkdf 64 4");
        byte[] password = "correct horse battery staple".getBytes(StandardCharsets.UTF_8);
        byte[] salt = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
        byte[] expResult = Bin.toByteArray("11ff9061d967b308b5db9f550ba2aeb2c94b3754e42146bf0baeea7058ddf8469a53c19eb2bab7c0758cde5492731846540568c733be537d196ee8bade899b50");
        BCryptPBKDF kdf = new BCryptPBKDF();
        kdf.init(4, salt, 64);
        byte[] result = kdf.kdf(password);
        
        System.out.println(Bin.toHex(expResult));
        System.out.println(Bin.toHex(result));
        assertArrayEquals(expResult, result);
    }

    /**
     * Test of init method, of class BCryptPBKDF.
     */
    @Test
    public void testkdf31_2() {
        System.out.println("bcrypt_pbkdf 31 2");
        byte[] password = "パスワード".getBytes(StandardCharsets.UTF_8);
        byte[] salt = {0,1,2,3};
        byte[] expResult = Bin.toByteArray("a9e24d8d4691b59204b28cb9cc222727da531f64038df36b01c27d0a87b2ca");
        BCryptPBKDF kdf = new BCryptPBKDF();
        kdf.init(2, salt, 31);
        byte[] result = kdf.kdf(password);
        
        System.out.println(Bin.toHex(expResult));
        System.out.println(Bin.toHex(result));
        assertArrayEquals(expResult, result);
    }

    /**
     * Test of init method, of class BCryptPBKDF.
     */
    @Test
    public void testkdf100_1() {
        System.out.println("bcrypt_pbkdf 100 1");
        byte[] password = "p".getBytes(StandardCharsets.UTF_8);
        byte[] salt = {'s'};
        byte[] expResult = Bin.toByteArray("caf5c2b0f799fd19b35d992058d481ecce6d7abee5edb5a4bddfa08f7c10711f87c832cbd497db6e67817ba8175d1ee5fc83595123811c5c5d9fe55e030b3ecd9d512e7cb130b8efb22846e455162ca99ad7a8b58683bd7db27d9d034add42bf32a399d4");
        BCryptPBKDF kdf = new BCryptPBKDF();
        kdf.init(1, salt, 100);
        byte[] result = kdf.kdf(password);
        
        System.out.println(Bin.toHex(expResult));
        System.out.println(Bin.toHex(result));
        assertArrayEquals(expResult, result);
    }

}
