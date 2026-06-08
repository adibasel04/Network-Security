"""
Combined PGP and S/MIME Demo
"""

from compression import compress_message, decompress_message
from encryption import (
    encrypt_message,
    decrypt_message,
    encrypt_session_key,
    decrypt_session_key,
)
from signature import sign_message, verify_signature
from key_generation import generate_rsa_keys


def pgp_demo(message=None, aes_key_size=32, rsa_key_size=2048, verbose=True):
    if message is None:
        message = b"This is a secure PGP test message."

    if verbose:
        print("\n========== PGP DEMO ==========")
        print(f"Original message: {message}")

    sender_private, sender_public = generate_rsa_keys(key_size=rsa_key_size)
    recipient_private, recipient_public = generate_rsa_keys(key_size=rsa_key_size)

    compressed = compress_message(message)
    signature = sign_message(compressed, sender_private)

    ciphertext, session_key, nonce, tag = encrypt_message(
        compressed,
        key_size=aes_key_size,
    )

    encrypted_session_key = encrypt_session_key(session_key, recipient_public)
    decrypted_session_key = decrypt_session_key(encrypted_session_key, recipient_private)

    decrypted_compressed = decrypt_message(
        ciphertext,
        decrypted_session_key,
        nonce,
        tag,
    )

    signature_valid = verify_signature(
        decrypted_compressed,
        signature,
        sender_public,
    )

    final_message = decompress_message(decrypted_compressed)

    if verbose:
        print(f"Compressed size: {len(compressed)} bytes")
        print(f"Ciphertext size: {len(ciphertext)} bytes")
        print(f"Encrypted session key size: {len(encrypted_session_key)} bytes")
        print(f"Signature size: {len(signature)} bytes")
        print(f"Recovered message: {final_message}")
        print(f"Signature valid: {signature_valid}")

    return {
        "message": message,
        "compressed": compressed,
        "ciphertext": ciphertext,
        "session_key": session_key,
        "encrypted_session_key": encrypted_session_key,
        "nonce": nonce,
        "tag": tag,
        "signature": signature,
        "sender_public": sender_public,
        "signature_valid": signature_valid,
        "final_message": final_message,
    }


def smime_demo(message=None, aes_key_size=32, rsa_key_size=2048):
    if message is None:
        message = b"This is a secure S/MIME test message."

    print("\n S/MIME DEMO ")
    print(f"Original message: {message}")

    sender_private, sender_public = generate_rsa_keys(key_size=rsa_key_size)
    recipient_private, recipient_public = generate_rsa_keys(key_size=rsa_key_size)

    signature = sign_message(message, sender_private)

    ciphertext, session_key, nonce, tag = encrypt_message(
        message,
        key_size=aes_key_size,
    )

    encrypted_session_key = encrypt_session_key(session_key, recipient_public)
    decrypted_session_key = decrypt_session_key(encrypted_session_key, recipient_private)

    decrypted_message = decrypt_message(
        ciphertext,
        decrypted_session_key,
        nonce,
        tag,
    )

    signature_valid = verify_signature(
        decrypted_message,
        signature,
        sender_public,
    )

    print(f"Ciphertext size: {len(ciphertext)} bytes")
    print(f"Encrypted session key size: {len(encrypted_session_key)} bytes")
    print(f"Signature size: {len(signature)} bytes")
    print(f"Recovered message: {decrypted_message}")
    print(f"Signature valid: {signature_valid}")

    return {
        "message": message,
        "ciphertext": ciphertext,
        "session_key": session_key,
        "encrypted_session_key": encrypted_session_key,
        "nonce": nonce,
        "tag": tag,
        "signature": signature,
        "sender_public": sender_public,
        "signature_valid": signature_valid,
        "final_message": decrypted_message,
    }


def size_analysis_demo():
    print("\n========== SIZE ANALYSIS ==========")

    message = b"A" * 10000

    state = pgp_demo(
        message=message,
        verbose=False,
    )

    total_size = (
        len(state["ciphertext"])
        + len(state["encrypted_session_key"])
        + len(state["signature"])
        + len(state["nonce"])
        + len(state["tag"])
    )

    expansion_ratio = total_size / len(message)

    print(f"Original size: {len(message)} bytes")
    print(f"Compressed size: {len(state['compressed'])} bytes")
    print(f"Ciphertext size: {len(state['ciphertext'])} bytes")
    print(f"Signature size: {len(state['signature'])} bytes")
    print(f"Encrypted session key size: {len(state['encrypted_session_key'])} bytes")
    print(f"Nonce size: {len(state['nonce'])} bytes")
    print(f"Tag size: {len(state['tag'])} bytes")
    print(f"Total transmitted package size: {total_size} bytes")
    print(f"Expansion ratio: {expansion_ratio:.4f}")


def tampering_attack_demo():
    print("\n TAMPERING ATTACK DEMO ")

    state = pgp_demo(message=b"Attack detection test message.")

    tampered_ciphertext = bytearray(state["ciphertext"])
    tampered_ciphertext[0] ^= 1

    try:
        decrypt_message(
            bytes(tampered_ciphertext),
            state["session_key"],
            state["nonce"],
            state["tag"],
        )
        print("Tampering NOT detected.")
    except Exception as exc:
        print("Tampering detected successfully.")
        print(f"Reason: {type(exc).__name__}")


def wrong_key_verification_demo():
    print("\n WRONG KEY VERIFICATION DEMO ")

    state = pgp_demo(message=b"Wrong key verification test.")

    _, fake_public = generate_rsa_keys()

    valid_with_fake_key = verify_signature(
        state["compressed"],
        state["signature"],
        fake_public,
    )

    print(f"Verification using wrong public key: {valid_with_fake_key}")


def run_all():
    pgp_demo()
    smime_demo()
    size_analysis_demo()
    tampering_attack_demo()
    wrong_key_verification_demo()


if __name__ == "__main__":
    run_all()
