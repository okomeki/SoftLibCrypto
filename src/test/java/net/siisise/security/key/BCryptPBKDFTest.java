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

        System.out.println(Bin.toHex(result));
        assertArrayEquals(expResult, result);
    }

    /**
     * Test of init method, of class BCryptPBKDF.
     */
    @Test
    public void testkdf32_2() {
        System.out.println("bcrypt_pbkdf 32 2");
        byte[] password = "password".getBytes(StandardCharsets.UTF_8);
        byte[] salt = "salt".getBytes(StandardCharsets.UTF_8);
        byte[] expResult = Bin.toByteArray("571c71bdf23557f9e7990f48fb1a2d3a6ebd03d01a3e12a7f70b8503c9f9be38");
        BCryptPBKDF kdf = new BCryptPBKDF();
        kdf.init(100, salt, 32);
        byte[] result = kdf.kdf(password);
        
        System.out.println(Bin.toHex(result));
        assertArrayEquals(expResult, result);
    }
    
}
