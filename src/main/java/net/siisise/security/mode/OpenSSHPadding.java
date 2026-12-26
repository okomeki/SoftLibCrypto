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
package net.siisise.security.mode;

import net.siisise.io.Packet;
import net.siisise.io.PacketA;
import net.siisise.security.block.Block;

/**
 * Padding が数値埋め.
 * 0102030405 などの形
 */
public class OpenSSHPadding extends PKCS7Padding {
    
    public OpenSSHPadding(Block block) {
        super(block);
    }

    @Override
    public byte[] doFinalEncrypt(byte[] src, int offset, int length) {
        Packet enc = new PacketA();
        enc.write(encrypt(src, offset, length));
        byte[] encBlock = new byte[blockLength];
        int len = encBuffer.read(encBlock);
        if ( encBlock.length > len ) {
            int st = len - 1;
            int c = blockLength - len;
            
            for (int i = 1; i <= c; i++) {
                encBlock[st + i] = (byte)i;
            }
            enc.write(block.encrypt(encBlock, 0, blockLength));
        } else {
            enc.write(block.encrypt(encBlock, 0, blockLength));
            for (int i = 1; i <= blockLength; i++) {
                encBlock[i - 1] = (byte)i;
            }
            enc.write(block.encrypt(encBlock, 0, blockLength));
        }
        return enc.toByteArray();
    }

    @Override
    public byte[] doFinalDecrypt(byte[] src, int offset, int length) {
        Packet dec = new PacketA();
        dec.write(decrypt(src, offset, length));
        
        byte[] decBlock = new byte[blockLength];
        int len = decBuffer.read(decBlock);
        if ( decBlock.length > len ) {
            throw new IllegalStateException();
        } else {
            decBlock = block.decrypt(decBlock, 0, decBlock.length);
            byte l = decBlock[len -1];
            len = ((int)l) & 0xff;
            if ( len > blockLength ) {
                throw new IllegalStateException( "pad "+ len);
            }
            int st = blockLength - len - 1;
            for ( int i = 1; i <= l; i++) {
                if ( decBlock[st + i] != i) {
                    throw new IllegalStateException();
                }
            }
            dec.write(decBlock, 0, decBlock.length - len);
        }
        return dec.toByteArray();
    }
}
