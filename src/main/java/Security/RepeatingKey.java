package Security;

public class RepeatingKey {
    public String analyse(String plainText, String cipherText) {

        plainText = plainText.toLowerCase();
        cipherText = cipherText.toLowerCase();
        StringBuilder keyStream = new StringBuilder();
        for (int i = 0; i < plainText.length(); i++) {
            int p = plainText.charAt(i) - 'a';
            int c = cipherText.charAt(i) - 'a';
            char k = (char) (((c - p + 26) % 26) + 'a');
            keyStream.append(k);
        }
        String key = keyStream.toString();
        for (int i = 1; i <= key.length(); i++) {

            String supkey = key.substring(0, i);
            StringBuilder repeated = new StringBuilder();

            while (repeated.length() < key.length()) {
                repeated.append(supkey);
            }
            if (repeated.substring(0, key.length()).equals(key)) {
                return supkey;
            }
        }

        return key;
    }

    public String decrypt(String cipherText, String key) {

        cipherText = cipherText.toLowerCase();
        key = key.toLowerCase();
        StringBuilder extendedKey = new StringBuilder(key);
        while (extendedKey.length() < cipherText.length()) {
            extendedKey.append(extendedKey.charAt(extendedKey.length() - key.length()));
        }
        StringBuilder plainText = new StringBuilder();
        for (int i = 0; i < cipherText.length(); i++) {
            int c = cipherText.charAt(i) - 'a';
            int k = extendedKey.charAt(i) - 'a';

            plainText.append((char) (((c - k + 26) % 26) + 'a'));
        }

        return plainText.toString();
    }

    public String encrypt(String plainText, String key) {
        plainText = plainText.toLowerCase();
        key = key.toLowerCase();
        int plainLen = plainText.length();

        // Repeat key to match plaintext length
        StringBuilder extendedKey = new StringBuilder(key);
        while (extendedKey.length() < plainLen) {
            extendedKey.append(extendedKey.charAt(extendedKey.length() - key.length()));
        }

        StringBuilder cipherText = new StringBuilder();
        for (int i = 0; i < plainLen; i++) {
            int p = plainText.charAt(i) - 'a';
            int k = extendedKey.charAt(i) - 'a';
            cipherText.append((char) (((p + k) % 26) + 'a'));
        }

        return cipherText.toString();
    }
}
