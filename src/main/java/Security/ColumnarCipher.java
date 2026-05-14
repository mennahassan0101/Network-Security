package Security;

import java.util.*;

public class ColumnarCipher {

    public List<Integer> analyse(String plainText, String cipherText) {
        if (plainText == null || cipherText == null || plainText.length() != cipherText.length()) {
            return new ArrayList<>();
        }

        int n = plainText.length();
        if (n == 0) return new ArrayList<>();

        // Try different key sizes (column counts)
        for (int columns = 1; columns <= n; columns++) {
            String[] cols = new String[columns];
            int rows = (int) Math.ceil((double) n / columns);

            // Build the expected strings for each column based on the plaintext
            for (int c = 0; c < columns; c++) {
                StringBuilder sb = new StringBuilder();
                for (int r = 0; r < rows; r++) {
                    int index = r * columns + c;
                    if (index < n) {
                        sb.append(plainText.charAt(index));
                    }
                }
                cols[c] = sb.toString();
            }

            List<Integer> orderPermutation = new ArrayList<>();
            boolean[] used = new boolean[columns];

            // Check if the ciphertext is a valid permutation of these columns
            if (findPermutation(cipherText, cols, used, orderPermutation, 0)) {
                List<Integer> key = new ArrayList<>(Collections.nCopies(columns, 0));
                for (int i = 0; i < columns; i++) {
                    key.set(orderPermutation.get(i), i + 1);
                }
                return key;
            }
        }
        return new ArrayList<>();
    }

    private boolean findPermutation(String cipherText, String[] cols, boolean[] used, List<Integer> P, int currentLength) {
        if (currentLength == cipherText.length() && P.size() == cols.length) {
            return true;
        }

        for (int i = 0; i < cols.length; i++) {
            if (!used[i]) {
                String col = cols[i];
                if (cipherText.startsWith(col, currentLength)) {
                    used[i] = true;
                    P.add(i);
                    if (findPermutation(cipherText, cols, used, P, currentLength + col.length())) {
                        return true;
                    }
                    P.remove(P.size() - 1);
                    used[i] = false;
                }
            }
        }
        return false;
    }

    public String decrypt(String cipherText, List<Integer> key) {
        if (cipherText == null || cipherText.isEmpty() || key == null || key.isEmpty()) {
            return "";
        }

        int length = cipherText.length();
        int columns = key.size();
        int rows = (int) Math.ceil((double) length / columns);
        int remainder = length % columns;

        char[][] grid = new char[rows][columns];
        int index = 0;

        // Fill the grid vertically reading chunks based on key order
        for (int order = 1; order <= columns; order++) {
            int colIndex = key.indexOf(order);
            // Calculate column boundary logic depending on irregular grid sizes
            int colLen = (colIndex < remainder || remainder == 0) ? rows : rows - 1;

            for (int r = 0; r < colLen; r++) {
                if (index < length) {
                    grid[r][colIndex] = cipherText.charAt(index++);
                }
            }
        }

        StringBuilder result = new StringBuilder();
        // Read out row by row to decrypt
        for (int r = 0; r < rows; r++) {
            for (int c = 0; c < columns; c++) {
                if (grid[r][c] != '\0') {
                    result.append(Character.toUpperCase(grid[r][c]));
                }
            }
        }
        return result.toString();
    }

    public String encrypt(String plainText, List<Integer> key) {
        if (plainText == null || plainText.isEmpty() || key == null || key.isEmpty()) {
            return "";
        }

        int columns = key.size();
        int rows = (int) Math.ceil((double) plainText.length() / columns);
        char[][] grid = new char[rows][columns];

        int count = 0;
        // Construct the matrix row by row
        for (int r = 0; r < rows; r++) {
            for (int c = 0; c < columns; c++) {
                if (count < plainText.length()) {
                    grid[r][c] = plainText.charAt(count++);
                } else {
                    grid[r][c] = '\0'; // Empty characters for irregular grids (No 'x' padding)
                }
            }
        }

        StringBuilder cipherText = new StringBuilder();
        // Extract out vertically (column by column) based on Key numerical order
        for (int order = 1; order <= columns; order++) {
            int colIndex = key.indexOf(order);
            for (int r = 0; r < rows; r++) {
                if (grid[r][colIndex] != '\0') {
                    cipherText.append(Character.toUpperCase(grid[r][colIndex]));
                }
            }
        }
        return cipherText.toString();
    }
}