package Security;

public class AutoKey {
    public String analyse(String plainText, String cipherText) {

        plainText = plainText.toLowerCase();
        cipherText = cipherText.toLowerCase();

        StringBuilder autokey = new StringBuilder();

        for (int i = 0; i < plainText.length(); i++) {

            int p = plainText.charAt(i) - 'a';
            int c = cipherText.charAt(i) - 'a';

            char k = (char)((c - p +26) % 26 + 'a');
            autokey.append(k);
        }

        String key = autokey.toString();
        StringBuilder originalkey = new StringBuilder();

        for (int i = 1; i <= key.length(); i++) {
            String supkey=key.substring(0,i);
            StringBuilder anotherautokey=new StringBuilder(supkey);
            anotherautokey.append(plainText);
             if(anotherautokey.substring(0,key.length()).equals(key)){
                 originalkey.append(supkey);
                 break;
             }
        }

        return originalkey.toString();
    }

    public String decrypt(String cipherText, String key) {
        cipherText = cipherText.toLowerCase();
        key = key.toLowerCase();

        StringBuilder plainText = new StringBuilder(key);

        for (int i = 0; i < cipherText.length(); i++) {

            int c = cipherText.charAt(i) - 'a';
            int k;

            if (i < key.length()) {
                k = key.charAt(i) - 'a';
            } else {
                k = plainText.charAt(i) - 'a';
            }

            char p = (char)((c - k +26) % 26 + 'a');
            plainText.append(p);
        }

        return plainText.substring(key.length());
    }

    public String encrypt(String plainText, String key) {
        plainText = plainText.toLowerCase();
        key = key.toLowerCase();
        int len = plainText.length();

        // Extend key using the plaintext
        StringBuilder autoKey = new StringBuilder(key);
        if (autoKey.length() < len) {
            int diffLen = len - autoKey.length();
            for (int i = 0; i < diffLen; i++) {
                autoKey.append(plainText.charAt(i));
            }
        }

        StringBuilder cipherText = new StringBuilder();
        for (int i = 0; i < len; i++) {
            int p = plainText.charAt(i) - 'a';
            int k = autoKey.charAt(i) - 'a';
            cipherText.append((char) (((p + k) % 26) + 'a'));
        }
        return cipherText.toString();
    }
}
