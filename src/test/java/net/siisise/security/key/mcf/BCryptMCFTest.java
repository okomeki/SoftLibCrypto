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
package net.siisise.security.key.mcf;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * BCrypt MCF
 */
public class BCryptMCFTest {

    public BCryptMCFTest() {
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
     * Test of generate method, of class BCryptMCF.
     */
    @Test
    public void testGenerate() {
        System.out.println("generate");

        String pass = "sample";
        BCryptMCF instance = new BCryptMCF();
        String result = instance.generate(pass);
        assertEquals(result.length(), 60);
    }

    /**
     * Test of gen method, of class BCryptMCF.
     */
    @Test
    public void testGen() {
        System.out.println("gen");
        int cost = 10;
        String pass = "sample";
        BCryptMCF instance = new BCryptMCF();
        String result = instance.gen(cost, pass);
        assertEquals(result.length(), 60);
    }

    /**
     * Test of encode method, of class BCryptMCF.
     */
    @Test
    public void testEncode() {
        System.out.println("encode");
        int cost = 10;
        byte[] salt = new byte[] {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
        String pass = "sample";
        BCryptMCF instance = new BCryptMCF();
        String expResult = "$2b$10$..CA.uOD/eaGAOmJB.yMBuqD1oFqfHOaLFRZelev.zqAhHGpBtOJ6";
        String result = instance.encode(cost, salt, pass);
        assertEquals(expResult, result);
    }

    /**
     * Test of verify method, of class BCryptMCF.
     */
    @Test
    public void testVerify() {
        System.out.println("verify");
        String pass = "password";
        String code1 = "$2a$12$NT0I31Sa7ihGEWpka9ASYrEFkhuTNeBQ2xfZskIiiJeyFXhRgS.Sy";
        String code2 = "$2b$13$HMQTprwhaUwmir.g.ZYoXuRJhtsbra4uj.qJPHrKsX5nGlhpts0jm";
        String code3 = "$2b$08$0olY8.pa56LJzxuwPJ1HWuXyb4Zy0rTi/TV2e367LjlTb0iZYR3Ae";

        BCryptMCF instance = new BCryptMCF("2b", 10);
        boolean expResult = true;
        {
        boolean result = instance.verify(pass, code3);
        assertEquals(expResult, result);
        }
        {
        boolean result = instance.verify(pass, code2);
        assertEquals(expResult, result);
        }
        boolean result = instance.verify(pass, code1);
        assertEquals(expResult, result);
    }

}
