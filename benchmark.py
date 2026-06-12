import time
import os

# Safely import the cryptography functions from your specifically named file
crypto_gui = __import__("crypto_gui (1)")
aes_encrypt = crypto_gui.aes_encrypt
aes_decrypt = crypto_gui.aes_decrypt
lfsr_encrypt_decrypt = crypto_gui.lfsr_encrypt_decrypt

def run_file_benchmark():
    # Targets your exact Notepad filenames matching your image
    sizes = [
        ("1 KB", "test_1kb.txt"),
        ("100 KB", "test_100kb.txt"),
        ("1 MB", "test_1mb.txt")
    ]
    
    # Setup standard test parameters (AES 128-bit key and standard LFSR taps)
    aes_key = b"1234567890123456"  
    lfsr_seed = [1, 0, 1, 0, 1, 0, 1, 0]
    lfsr_taps = [0, 2, 3, 5]

    print("=" * 68)
    print(f"{'FILE SIZE':<10} | {'ALGORITHM':<10} | {'ENCRYPTION (ms)':<16} | {'DECRYPTION (ms)':<16}")
    print("=" * 68)

    for label, filename in sizes:
        # Check if the text file exists in the directory
        if not os.path.exists(filename):
            print(f"{label:<10} | ❌ Error: '{filename}' not found in this folder.")
            print("-" * 68)
            continue
            
        # Read the raw byte data from your text file
        with open(filename, "rb") as f:
            test_data = f.read()
        
        # --- AES CBC Performance Test ---
        t0 = time.perf_counter()
        aes_ciphertext = aes_encrypt(test_data, aes_key)
        aes_enc_time = (time.perf_counter() - t0) * 1000 # Convert to milliseconds
        
        t0 = time.perf_counter()
        aes_decrypted = aes_decrypt(aes_ciphertext, aes_key)
        aes_dec_time = (time.perf_counter() - t0) * 1000 # Convert to milliseconds
        
        print(f"{label:<10} | {'AES':<10} | {aes_enc_time:<13.3f} ms | {aes_dec_time:<13.3f} ms")
        
        # --- LFSR Stream Performance Test ---
        t0 = time.perf_counter()
        lfsr_ciphertext = lfsr_encrypt_decrypt(test_data, lfsr_seed, lfsr_taps)
        lfsr_enc_time = (time.perf_counter() - t0) * 1000 # Convert to milliseconds
        
        t0 = time.perf_counter()
        lfsr_decrypted = lfsr_encrypt_decrypt(lfsr_ciphertext, lfsr_seed, lfsr_taps)
        lfsr_dec_time = (time.perf_counter() - t0) * 1000 # Convert to milliseconds
        
        print(f"{label:<10} | {'LFSR':<10} | {lfsr_enc_time:<13.3f} ms | {lfsr_dec_time:<13.3f} ms")
        print("-" * 68)

        # Confirm data processed matches perfectly back to original state
        assert test_data == aes_decrypted, f"AES failed integrity check at {label}"
        assert test_data == lfsr_decrypted, f"LFSR failed integrity check at {label}"

    print("✅ All benchmarks complete! Data integrity verified successfully.")

if __name__ == "__main__":
    run_file_benchmark()