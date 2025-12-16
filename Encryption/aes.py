from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64

class AESGCMEncryptor:
    def __init__(self, key_size=256):
        self.key = get_random_bytes(key_size // 8)
    
    def encrypt(self, plaintext):
        """Encrypt with authentication"""
        cipher = AES.new(self.key, AES.MODE_GCM)
        
        ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode())
        
        # Return nonce + ciphertext + tag
        return base64.b64encode(cipher.nonce + ciphertext + tag).decode()
    
    def decrypt(self, encrypted_data):
        """Decrypt and verify authenticity"""
        data = base64.b64decode(encrypted_data)
        
        nonce = data[:16]
        ciphertext = data[16:-16]
        tag = data[-16:]
        
        cipher = AES.new(self.key, AES.MODE_GCM, nonce=nonce)
        
        try:
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            return plaintext.decode()
        except ValueError:
            print("❌ Authentication failed: Data was tampered!")
            return None


# Usage
if __name__ == "__main__":
    gcm = AESGCMEncryptor()
    
    message = "Authenticated message1"
    encrypted = gcm.encrypt(message)
    print(f"Encrypted (authenticated): {encrypted}")
    
    decrypted = gcm.decrypt(encrypted)
    print(f"Decrypted: {decrypted}")
