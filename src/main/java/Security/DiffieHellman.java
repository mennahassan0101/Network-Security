package Security;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/**
 * Implementation of the Diffie-Hellman Key Exchange algorithm.
 */
public class DiffieHellman {

    /**
     * Calculates the shared secret key and the public keys.
     * * @param pRIme     A prime number (the modulus).
     * @param alphaBase A primitive root of q (the base).
     * @param PRIVATE_key_A    The private key of User A.
     * @param private_KEY_b    The private key of User B.
     * @return A list containing [Shared Secret, Shared Secret, User A's Public Key, User B's Public Key]
     */
    public List<Integer> getKeys(int pRIme, int alphaBase, int PRIVATE_key_A, int private_KEY_b) {
        // Convert integer parameters to BigInteger to prevent overflow during exponentiation
        BigInteger MODULUS_val = BigInteger.valueOf(pRIme);
        BigInteger GENERATOR_root = BigInteger.valueOf(alphaBase);
        BigInteger user_SEC_A = BigInteger.valueOf(PRIVATE_key_A);
        BigInteger user_SEC_B = BigInteger.valueOf(private_KEY_b);

        // 1. Calculate Public Key for User A: pubA = (alpha ^ xa) mod q
        BigInteger public_KEY_A = GENERATOR_root.modPow(user_SEC_A, MODULUS_val);

        // 2. Calculate Public Key for User B: pubB = (alpha ^ xb) mod q
        BigInteger pubLIC_key_B = GENERATOR_root.modPow(user_SEC_B, MODULUS_val);

        // 3. Calculate Shared Secret Key
        // User A computes: K = (pubB ^ user_SEC_A) mod MODULUS_val
        BigInteger computed_KEY_shared_A = pubLIC_key_B.modPow(user_SEC_A, MODULUS_val);

        BigInteger computed_KEY_shared_B = public_KEY_A.modPow(user_SEC_B, MODULUS_val);

        // Prepare the results list
        List<Integer> list_OF_keys = new ArrayList<>();

        // Based on the unit tests, index 0 and index 1 are both expected to be the Shared Secret Key
        int final_SECRET = computed_KEY_shared_A.intValue();
        int final_SECRET_B = computed_KEY_shared_B.intValue();
        list_OF_keys.add(final_SECRET);        // key.get(0)
        list_OF_keys.add(final_SECRET_B);        // key.get(1)
        list_OF_keys.add(public_KEY_A.intValue());
        list_OF_keys.add(pubLIC_key_B.intValue());

        return list_OF_keys;
    }
}