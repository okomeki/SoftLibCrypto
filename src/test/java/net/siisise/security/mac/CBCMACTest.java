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
package net.siisise.security.mac;

import java.nio.charset.StandardCharsets;
import net.siisise.lang.Bin;
import net.siisise.security.block.AES;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * RFC 3566
 */
public class CBCMACTest {
    
    public CBCMACTest() {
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
     * Test of sign method, of class CBCMAC.
     */
    @Test
    public void test3602_1() {
        System.out.println("RFC 3602 Case #1");
        CBCMAC instance = new CBCMAC(new AES());
        byte[] key = Bin.toByteArray("06a9214036b8a15b512e03d534120006");
        byte[] IV = Bin.toByteArray("3dafba429d9eb430b422da802c9fac41");
        byte[] text = "Single block msg".getBytes(StandardCharsets.US_ASCII);
        byte[] expResult = Bin.toByteArray("e353779c1079aeb82708942dbe77181a");
        instance.init(IV, key);
        instance.update(text);
        byte[] result = instance.sign();
        assertArrayEquals(expResult, result);
    }

    /**
     * Test of sign method, of class CBCMAC.
     */
    @Test
    public void test3602_2() {
        System.out.println("RFC 3602 Case #2");
        CBCMAC instance = new CBCMAC(new AES());
        byte[] key = Bin.toByteArray("c286696d887c9aa0611bbb3e2025a45a");
        byte[] IV = Bin.toByteArray("562e17996d093d28ddb3ba695a2e6f58");
        byte[] text = Bin.toByteArray("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] expResult = Bin.toByteArray("7586602d253cfff91b8266bea6d61ab1");
        instance.init(IV, key);
        instance.update(text);
        byte[] result = instance.sign();
        assertArrayEquals(expResult, result);
    }

    /**
     * Test of sign method, of class CBCMAC.
     */
    @Test
    public void test3602_3() {
        System.out.println("RFC 3602 Case #3");
        CBCMAC instance = new CBCMAC(new AES());
        byte[] key = Bin.toByteArray("6c3ea0477630ce21a2ce334aa746c2cd");
        byte[] IV = Bin.toByteArray("c782dc4c098c66cbd9cd27d825682c81");
        byte[] text = "This is a 48-byte message (exactly 3 AES blocks)".getBytes(StandardCharsets.US_ASCII);
        byte[] expResult = Bin.toByteArray("021c19216bad525c8579695d83ba2684");
        instance.init(IV, key);
        instance.update(text);
        byte[] result = instance.sign();
        assertArrayEquals(expResult, result);
    }

    /**
     * Test of getMacLength method, of class CBCMAC.
     */
    @Test
    public void testGetMacLength() {
        System.out.println("getMacLength");
        CBCMAC instance = new CBCMAC(new AES());
        int expResult = 16;
        int result = instance.getMacLength();
        assertEquals(expResult, result);
    }
    
}
