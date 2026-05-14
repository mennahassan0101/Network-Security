package Security;

import java.util.List;

public class ElGamal {
    public List<Long> encrypt(int q, int alpha, int y, int k, int m) {
        long c1 = modPow(alpha, k, q);
        long s = modPow(y, k, q);
        long c2 = (m * s) % q;
        return List.of(c1, c2);
    }

    public int decrypt(int c1, int c2, int x, int q) {
        // Step 1: Reconstruct the shared secret s = c1^x mod q
        long s = modPow(c1, x, q);

        // Step 2: Calculate the modular inverse of s modulo q
        // Using Fermat's Little Theorem: s^-1 ≡ s^(q-2) mod q
        long sInverse = modPow(s, q - 2, q);

        // Step 3: Recover the original message m = (c2 * s^-1) mod q
        long m = (c2 * sInverse) % q;

        // Cast back to int since the original message domain is bound by q
        return (int) m;
    }

    public static long modPow(long base, long exp, long mod) {
        long result = 1;
        base = base % mod;

        while (exp > 0) {
            if ((exp & 1) == 1) {
                result = (result * base) % mod;
            }
            exp >>= 1;
            base = (base * base) % mod;
        }
        return result;
    }
}
