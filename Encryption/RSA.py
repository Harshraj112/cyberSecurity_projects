from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
import base64

class RSAEncryptor:
    def __init__(self, key_size=2048):
        """Generate RSA key pair"""
        self.key = RSA.generate(key_size)
        self.public_key = self.key.publickey()
    
    def save_keys(self, private_file, public_file):
        """Save private and public keys"""
        with open(private_file, 'wb') as f:
            f.write(self.key.export_key())
        
        with open(public_file, 'wb') as f:
            f.write(self.public_key.export_key())
        
        print(f"✓ Keys saved: {private_file}, {public_file}")
    
    @classmethod
    def load_private_key(cls, filename):
        """Load private key from file"""
        with open(filename, 'rb') as f:
            key = RSA.import_key(f.read())
        
        encryptor = cls.__new__(cls)
        encryptor.key = key
        encryptor.public_key = key.publickey()
        return encryptor
    
    @classmethod
    def load_public_key(cls, filename):
        """Load only public key from file"""
        with open(filename, 'rb') as f:
            public_key = RSA.import_key(f.read())
        
        encryptor = cls.__new__(cls)
        encryptor.public_key = public_key
        encryptor.key = None
        return encryptor
    
    def encrypt(self, plaintext):
        """Encrypt using public key"""
        cipher = PKCS1_OAEP.new(self.public_key)
        ciphertext = cipher.encrypt(plaintext.encode())
        return base64.b64encode(ciphertext).decode()
    
    def decrypt(self, ciphertext):
        """Decrypt using private key"""
        if self.key is None:
            print("❌ Error: Private key not available")
            return None
        
        cipher = PKCS1_OAEP.new(self.key)
        try:
            plaintext = cipher.decrypt(base64.b64decode(ciphertext))
            return plaintext.decode()
        except Exception as e:
            print(f"❌ Decryption failed: {e}")
            return None


# Usage Example
if __name__ == "__main__":
    # Generate and save keys
    print("=== RSA Key Generation ===")
    rsa = RSAEncryptor(key_size=2048)
    rsa.save_keys('private_key.pem', 'public_key.pem')
    
    # Alice encrypts message with Bob's public key
    print("\n=== Alice Encrypts ===")
    message = "Secret message from Alice to Bob"
    encrypted = rsa.encrypt(message)
    print(f"Original: {message}")
    print(f"Encrypted: {encrypted[:50]}...")
    
    # Bob decrypts with his private key
    print("\n=== Bob Decrypts ===")
    rsa_bob = RSAEncryptor.load_private_key('private_key.pem')
    decrypted = rsa_bob.decrypt(encrypted)
    print(f"Decrypted: {decrypted}")
    
    # Eve can only use public key (can't decrypt)
    print("\n=== Eve only has public key ===")
    rsa_eve = RSAEncryptor.load_public_key('public_key.pem')
    print(f"Eve can encrypt: {rsa_eve.encrypt('test')[:30]}...")
    print("Eve cannot decrypt without private key!")


class SecureCommunication:
    def __init__(self, party_name, key_size=2048):
        self.name = party_name
        self.rsa = RSAEncryptor(key_size)
        self.received_messages = []
    
    def share_public_key(self):
        """Share public key with other party"""
        return self.rsa.public_key.export_key()
    
    def send_message(self, recipient_public_key, message):
        """Send encrypted message to recipient"""
        recipient_rsa = RSAEncryptor.__new__(RSAEncryptor)
        recipient_rsa.public_key = RSA.import_key(recipient_public_key)
        recipient_rsa.key = None
        
        encrypted = recipient_rsa.encrypt(message)
        print(f"{self.name} sends: {message}")
        print(f"Encrypted: {encrypted[:50]}...")
        return encrypted
    
    def receive_message(self, encrypted_message):
        """Receive and decrypt message"""
        decrypted = self.rsa.decrypt(encrypted_message)
        self.received_messages.append(decrypted)
        print(f"{self.name} received: {decrypted}")
        return decrypted


# Scenario: Alice and Bob communicate
if __name__ == "__main__":
    alice = SecureCommunication("Alice")
    bob = SecureCommunication("Bob")
    
    # Exchange public keys
    alice_public = alice.share_public_key()
    bob_public = bob.share_public_key()
    
    # Alice sends to Bob
    print("\n=== Alice sends to Bob ===")
    msg1 = alice.send_message(bob_public, "Hello Bob, this is Alice!")
    bob.receive_message(msg1)
    
    # Bob sends to Alice
    print("\n=== Bob sends to Alice ===")
    msg2 = bob.send_message(alice_public, "Hi Alice! Nice to hear from you!")
    alice.receive_message(msg2)
