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
package net.siisise.security.block;

/**
 * とりあえず暗号化しない形式.
 * Padding用など
 */
public class PlainBlock extends IntBlock {

    @Override
    public int getBlockLength() {
        return 64;
    }

    @Override
    public void init(byte[]... keyandparam) {
    }

    @Override
    public int[] encrypt(int[] src, int offset) {
        return new int[] {src[offset], src[offset+1]};
    }

    @Override
    public int[] decrypt(int[] src, int offset) {
        return new int[] {src[offset], src[offset+1]};
    }
    
}
