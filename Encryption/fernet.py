from cryptography.fernet import Fernet, InvalidToken
import os

class SimpleEncryptor:
    def __init__(self, key_file='secret.key'):
        self.key_file = key_file
        self.cipher = None
        self.load_or_create_key()
    
    def load_or_create_key(self):
        """Load existing key or create a new one"""
        if os.path.exists(self.key_file):
            with open(self.key_file, 'rb') as f:
                key = f.read()
        else:
            key = Fernet.generate_key()
            with open(self.key_file, 'wb') as f:
                f.write(key)
            print(f"✓ New key created and saved to {self.key_file}")
        
        self.cipher = Fernet(key)
    
    def encrypt_text(self, plaintext):
        """Encrypt text message"""
        try:
            ciphertext = self.cipher.encrypt(plaintext.encode())
            return ciphertext.decode()
        except Exception as e:
            print(f"Encryption failed: {e}")
            return None
    
    def decrypt_text(self, ciphertext):
        """Decrypt text message"""
        try:
            plaintext = self.cipher.decrypt(ciphertext.encode())
            return plaintext.decode()
        except InvalidToken:
            print("❌ Decryption failed: Invalid token or wrong key")
            return None
        except Exception as e:
            print(f"Decryption failed: {e}")
            return None
    
    def encrypt_file(self, input_file, output_file):
        """Encrypt entire file"""
        try:
            with open(input_file, 'rb') as f:
                data = f.read()
            
            encrypted_data = self.cipher.encrypt(data)
            
            with open(output_file, 'wb') as f:
                f.write(encrypted_data)
            
            print(f"✓ File encrypted: {input_file} -> {output_file}")
        except Exception as e:
            print(f"File encryption failed: {e}")
    
    def decrypt_file(self, input_file, output_file):
        """Decrypt entire file"""
        try:
            with open(input_file, 'rb') as f:
                encrypted_data = f.read()
            
            decrypted_data = self.cipher.decrypt(encrypted_data)
            
            with open(output_file, 'wb') as f:
                f.write(decrypted_data)
            
            print(f"✓ File decrypted: {input_file} -> {output_file}")
        except InvalidToken:
            print("❌ File decryption failed: Wrong key or corrupted file")
        except Exception as e:
            print(f"File decryption failed: {e}")


# Usage
if __name__ == "__main__":
    # Initialize encryptor
    encryptor = SimpleEncryptor()
    
    # Encrypt/decrypt text
    print("\n--- Text Encryption ---")
    secret = "My password is 12345"
    encrypted = encryptor.encrypt_text(secret)
    print(f"Original: {secret}")
    print(f"Encrypted: {encrypted}")
    
    decrypted = encryptor.decrypt_text(encrypted)
    print(f"Decrypted: {decrypted}")
    
    # Encrypt/decrypt file
    print("\n--- File Encryption ---")
    # Create a test file
    with open('test_file.txt', 'w') as f:
        f.write("Confidential data inside this file")
    
    encryptor.encrypt_file('test_file.txt', 'test_file.encrypted')
    encryptor.decrypt_file('test_file.encrypted', 'test_file_decrypted.txt')
