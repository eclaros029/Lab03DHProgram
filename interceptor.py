import random
import hashlib

P_HEX = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF"
P = int(P_HEX, 16)
G = 2

STUDENT_NAME = "Eli" 

class SecurePRNG:
    def __init__(self, seed_int):
        seed_bytes = seed_int.to_bytes((seed_int.bit_length() + 7) // 8, "big")
        self.state = hashlib.sha256(seed_bytes).digest()

    def generate(self, n):
        out = b""
        while len(out) < n:
            block = hashlib.sha256(self.state).digest()
            out += block
            self.state = hashlib.sha256(self.state + block).digest()
            print(f"[PRNG Generator Step] State: {self.state.hex()[:10]}... Block: {block.hex()[:10]}...")
        return out[:n]
    
def stream_cipher(message, prng):
    message_bytes = message.encode() if isinstance(message, str) else message
    keystream = prng.generate(len(message_bytes))
    
    result = bytes([b ^ k for b, k in zip(message_bytes, keystream)])
    return result


class Entity:
    def __init__(self, name):
        self.name = name
        self.private_key = random.randint(2**20, 2**30)
        self.public_key = pow(G, self.private_key, P)
        self.shared_secret = None
        self.cipher_engine = None

    def get_public_hex(self):
        return hex(self.public_key)[2:]

    def calculate_secret(self, other_public_key):
        self.shared_secret = pow(other_public_key, self.private_key, P)
        self.cipher_engine = SecurePRNG(self.shared_secret)
        return self.shared_secret

class Mallory(Entity):
    def __init__(self):
        super().__init__("Mallory")
        self.private_key = random.randint(2**20, 2**30)
        self.public_key = pow(G, self.private_key, P)
        
        self.secret_with_alice = None
        self.secret_with_bob = None
        self.prng_alice = None
        self.prng_bob = None

    def intercept_key_exchange(self, sender_public_key, target):

        secret = pow(sender_public_key, self.private_key, P)
        
        if target == "Bob":
            self.secret_with_alice = secret
            self.prng_alice = SecurePRNG(secret)
            print(f"[ATTACK] Mallory intercepted Public Key destined for {target}!")
            print(f"Mallory's Shared Secret with Alice: {str(secret)[:20]}...")
            print(f"[ATTACK] Mallory forwarding HER public key to {target}...")
            
        elif target == "Alice":
            self.secret_with_bob = secret
            self.prng_bob = SecurePRNG(secret)
            print(f"[ATTACK] Mallory intercepted Public Key destined for {target}!")
            print(f"Mallory's Shared Secret with Bob: {str(secret)[:20]}...")
            print(f"[ATTACK] Mallory forwarding HER public key to {target}...")
            
        return self.public_key

    def intercept_message(self, encrypted_bytes):

        print(f"[ATTACK] Mallory intercepted encrypted message!")
        
        decrypted_bytes = stream_cipher(encrypted_bytes, self.prng_alice)
        plaintext = decrypted_bytes.decode(errors='ignore')
        
        print(f"Mallory Decrypted Plaintext: {plaintext}")
        
        modified_text = plaintext.replace(STUDENT_NAME, "Mallory")
        print(f"[ATTACK] Mallory Modifying Payload to: '{modified_text}'")
        
        re_encrypted_bytes = stream_cipher(modified_text, self.prng_bob)
        
        return re_encrypted_bytes


def main():
    print("Using Diffie-Hellman Parameters:")
    print(f"P (hex): {P_HEX[:50]}...")
    print(f"G: {G}")
    print("-" * 60)

    print("\n" + "="*20 + " SCENARIO A: BENIGN (SECURE) COMMUNICATION " + "="*20)
    
    alice = Entity("Alice")
    bob = Entity("Bob")

    print(f"Alice Private Key (a): {str(alice.private_key)[:15]}...")
    print(f"Alice Public Key (g^a mod P): {str(alice.public_key)[:15]}...")
    print(f"Bob Private Key (b): {str(bob.private_key)[:15]}...")
    print(f"Bob Public Key (g^b mod P): {str(bob.public_key)[:15]}...")
    
    print("\n[STEP] Step 1: Public Key Exchange")
    bob.calculate_secret(alice.public_key)
    print(f"Bob received Key: {alice.get_public_hex()[:20]}...")
    
    alice.calculate_secret(bob.public_key)
    print(f"Alice received Key: {bob.get_public_hex()[:20]}...")

    print("\n[STEP] Step 2: Calculating Shared Secrets")
    print(f"Alice Calculated Shared Secret: {str(alice.shared_secret)[:20]}...")
    print(f"Bob Calculated Shared Secret:   {str(bob.shared_secret)[:20]}...")
    
    if alice.shared_secret == bob.shared_secret:
        print("[SUCCESS] Secrets Match! Secure Channel Established.")
    else:
        print("[FAIL] Secrets do not match.")

    print("\n[STEP] Step 3: Secure Message Transmission")
    message = f"Use {STUDENT_NAME} for the test."
    print(f"Alice sending: {message}")
    
    encrypted = stream_cipher(message, alice.cipher_engine)
    print(f"Encrypted (Hex): {encrypted.hex()[:30]}...")
    
    decrypted_bytes = stream_cipher(encrypted, bob.cipher_engine)
    print(f"Bob decrypted: {decrypted_bytes.decode()}")
    print("[SUCCESS] Communication Integrity Verified.")


    print("\n\n" + "="*20 + " SCENARIO B: MALICIOUS (MITM) ATTACK " + "="*20)
    
    alice = Entity("Alice")
    bob = Entity("Bob")

    print(f"Alice Private Key: {alice.private_key}")
    print(f"Alice Public Key (g^a mod P): {str(alice.public_key)[:15]}...")
    print(f"Bob Private Key: {bob.private_key}")
    print(f"Bob Public Key (g^b mod P): {str(bob.public_key)[:15]}...")
    
    attacker = Mallory() 
    print(f"Mallory Private Key: {attacker.private_key}")
    print(f"Mallory Public Key (g^private_key mod P): {str(attacker.public_key)[:15]}...")

    print("\n[STEP] Step 1: Mallory infiltrates the Network")
    print("[ATTACK] Mallory is now active on the network line.")

    print("\n[STEP] Step 2: Compromised Key Exchange")
    print("Alice sending key to Bob...")
    
    fake_key_from_mallory = attacker.intercept_key_exchange(alice.public_key, "Bob")
    bob.calculate_secret(fake_key_from_mallory)
    
    print("Bob sending key to Alice...")
    fake_key_from_mallory_2 = attacker.intercept_key_exchange(bob.public_key, "Alice")
    alice.calculate_secret(fake_key_from_mallory_2)

    print("\n[STEP] Step 3: Calculating Shared Secrets")
    print(f"Alice's Secret (with Mallory): {str(alice.shared_secret)[:20]}...")
    print(f"Bob's Secret (with Mallory):   {str(bob.shared_secret)[:20]}...")
    print("[ATTACK] NOTE: Alice and Bob have DIFFERENT secrets (MITM Successful).")

    print("\n[STEP] Step 4: Active Message Interception")
    message = f"Use {STUDENT_NAME} for the test."
    print(f"Alice sending: {message}")
    
    encrypted_by_alice = stream_cipher(message, alice.cipher_engine)
    print(f"Encrypted (Hex): {encrypted_by_alice.hex()[:30]}...")

    modified_encrypted = attacker.intercept_message(encrypted_by_alice)

    print("\n[STEP] Step 5: Victim Decryption")
    decrypted_by_bob = stream_cipher(modified_encrypted, bob.cipher_engine)
    print(f"Bob decrypted: {decrypted_by_bob.decode()}")
    print("[ATTACK] ATTACK SUCCESS: Bob received the modified message.")

if __name__ == "__main__":
    main()