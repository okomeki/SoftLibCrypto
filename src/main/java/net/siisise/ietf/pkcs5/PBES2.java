/*
 * Copyright 2022-2024 okome.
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
package net.siisise.ietf.pkcs5;

import net.siisise.ietf.pkcs.asn1.AlgorithmIdentifier;
import net.siisise.iso.asn1.ASN1Util;
import net.siisise.iso.asn1.ASN1X690;
import net.siisise.iso.asn1.tag.OBJECTIDENTIFIER;
import net.siisise.iso.asn1.tag.OCTETSTRING;
import net.siisise.iso.asn1.tag.SEQUENCE;
import net.siisise.iso.asn1.tag.SEQUENCEMap;
import net.siisise.security.block.Block;
import net.siisise.security.mac.MAC;

/**
 * RFC 8018 PKCS #5
 * Section 6.2. PBES2
 * A.4. PBES2
 */
public class PBES2 implements PBES {

    public static final OBJECTIDENTIFIER id_PBES2 = PBKDF2.PKCS5.sub(13);
    private PBKDF kdf;
    private Block block;
    // 1つなので仮
    private byte[][] params;

    /**
     * PBKDF2を指定して初期化.
     *
     * @param kdf PBKDF2
     */
    public PBES2(PBKDF kdf) {
        this.kdf = kdf;
    }

    /**
     * MACアルゴリズムを指定して初期化.
     *
     * @param hmac PBKDF2用疑似乱数関数 MAC PRF
     */
    public PBES2(MAC hmac) {
        this(new PBKDF2(hmac));
    }

    /**
     * 標準設定で初期化.
     * PBKDF2(HMAC-SHA1)
     */
    public PBES2() {
        kdf = new PBKDF2();
    }

    /**
     * hmac は設定済みのものを使う版.
     * password, salt, c から dk を作って block を初期化する.
     *
     * @param block XXX-CBC
     * @param password password
     * @param salt salt
     * @param c iteration count
     * @return パスワード設定済み暗号ブロック
     */
    public Block init(Block block, byte[] password, byte[] salt, int c) {
        kdf.init(salt, c);
        return init(block, password, kdf);
    }

    /**
     * 初期化.
     *
     * @param block 利用する暗号
     * @param password 鍵に利用するパスワード
     * @param kdf hmac, salt, c 設定済み PBKDF2
     * @return 設定済み暗号
     */
    public Block init(Block block, byte[] password, PBKDF kdf) {
        this.kdf = kdf;
        int[] nlen = block.getParamLength();
        int[] dkLens = new int[nlen.length];
        for (int i = 0; i < nlen.length; i++) {
            dkLens[i] = (nlen[i] + 7) / 8;
        }

        byte[][] dk = kdf.pbkdf(password, dkLens);
        block.init(dk);
        this.block = block;
        return block;
    }

    /*
     * saltをIVに使用する想定の仮.
     * @param block
     * @param password
     * @param salt salt
     * @param c iteration count
     * @return 
     */
 /*    public Block initAndSalt(Block block, byte[] password, byte[] salt, int c) {
        int[] nlen = block.getParamLength();
        nlen = new int[] {nlen[0]};
        int[] blen = new int[nlen.length];
        for (int i = 0; i < nlen.length; i++ ) {
            blen[i] = (nlen[i] + 7) / 8;
        }
        
        kdf.init(salt,c);
//        kdf.init(hmac);
        byte[][] dk = kdf.pbkdf(password, blen);
        
        block.init(dk[0], salt); // k, iv
        this.block = block;
        return block;
    }
     */
    /**
     * パスワードを利用した暗号の初期設定.
     *
     * @param block XXX-CBC
     * @param mac PBKDF2用疑似乱数関数 MAC PRF
     * @param password password
     * @param salt salt
     * @param c iteration count
     * @return ブロック暗号
     */
    public Block init(Block block, MAC mac, byte[] password, byte[] salt, int c) {
        kdf = new PBKDF2(mac);
        kdf.init(salt, c);
        init(block, password);
        return block;
    }

    /**
     * PBES2params から生成したあとパスワードだけ
     *
     * @param block 暗号
     * @param password パスワード
     */
    public void init(Block block, byte[] password) {
        // hmac.init();
        this.block = block;
//        int[] nlen = block.getParamLength(); // ビット
//        int[] blen = new int[nlen.length]; // バイト
//        for ( int i = 0; i < nlen.length; i++ ) {
//            blen[i] = (nlen[i] + 7) / 8;
//        }
//        byte[][] dk = kdf.pbkdf(password, blen);
//        block.init(dk); // k, iv
        init(password);
    }

    /**
     * iv設定用(仮)
     *
     * @param params iv
     */
    public void setParam(byte[]... params) {
        this.params = params;
    }

    /**
     * PBES2Paramからの生成想定.
     * iv 設定済みの場合はkeyのみ設定.
     *
     * @param password パスワード
     */
    @Override
    public void init(byte[] password) {
        int[] ps = block.getParamLength();
        if (params == null) { // ivの初期値がないとき
            params = new byte[0][];
        }
        int genCount = ps.length - params.length;

        // 一括生成のパターン
//        int genLen = 0;
//        for (int i = 0; i < genCount; i++) {
//            genLen += (ps[i] + 7) / 8;
//        }
//        byte[] genCode1 = kdf.kdf(password, genLen);
//        int s = (ps[0] + 7) / 8;
//        byte[] key = Arrays.copyOfRange(genCode1, 0, s);

// 分割生成のパターン
        int[] gs = new int[genCount];
        for (int i = 0; i < genCount; i++) {
            gs[i] = (ps[i] + 7) / 8;
        }
        byte[][] genCode = kdf.pbkdf(password, gs);

        byte[][] prs = new byte[ps.length][];
//        prs[0] = Arrays.copyOfRange(key, 0, s);
        System.arraycopy(genCode, 0, prs, 0, genCode.length);
        if (params.length >= 1) {
            System.arraycopy(params, 0, prs, genCount, params.length);
//            prs[1] = params[0];
        } else {
//            prs[1] = Arrays.copyOfRange(ll, s, s + (ps[1] + 7) / 8);
        }
        block.init(prs);
    }

    /**
     * ブロック長.
     *
     * @return ブロック長
     */
    @Override
    public int getBlockLength() {
        return block.getBlockLength();
    }

    /**
     * メッセージ1つを暗号化する.
     *
     * @param message Message メッセージ
     * @return ブロック長にpaddingされたメッセージの暗号
     */
    @Override
    public byte[] encrypt(byte[] message) {
        return block.doFinalEncrypt(message);
    }

    /**
     * 復号.
     *
     * @param c 暗号
     * @return Message 元メッセージ
     */
    @Override
    public byte[] decrypt(byte[] c) {
        return block.doFinalDecrypt(c);
    }

    void setBlock(Block encryptionScheme) {
        this.block = encryptionScheme;
    }

    /**
     * なんとなくAES-CBCっぽい暗号化で作る.
     *
     * @param message 原文
     * @param password パスワード
     * @return 暗号文
     */
    public static byte[] encryptAll(byte[] message, byte[] password) {
        PBES2params pa = PBES2params.gen();
        PBES2 es = pa.decode();
        es.init(password);
        byte[] c = es.encrypt(message);
        // ASN.1化 ToDo:名前
        SEQUENCEMap map = new SEQUENCEMap();
        map.put("keyDerivationFunc", new AlgorithmIdentifier(PBES2.id_PBES2, pa.encode()));
        map.put("encryptionScheme", new OCTETSTRING(c));

        return (byte[]) map.rebind(ASN1X690.DER);
    }

    public static byte[] decryptAll(byte[] compress, byte[] password) {
        SEQUENCE p8c = (SEQUENCE) ASN1Util.toASN1(compress);
        return decryptAll(p8c, password);
    }

    public static byte[] decryptAll(SEQUENCE p8c, byte[] pass) {
        AlgorithmIdentifier ai = AlgorithmIdentifier.decode((SEQUENCE) p8c.get(0));
        if (!ai.algorithm.equals(PBES2.id_PBES2)) {
            throw new java.lang.UnsupportedOperationException();
        }
        PBES2 es = PBES2params.decode((SEQUENCE) ai.parameters).decode();
        es.init(pass);
        OCTETSTRING body = (OCTETSTRING) p8c.get(1);
        return es.decrypt(body.getValue());
    }
}
