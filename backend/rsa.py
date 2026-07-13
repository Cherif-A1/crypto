# -*- coding: utf-8 -*-
"""
Module RSA pour le TP de Cryptographie.
Gère la génération de clés de tailles variables (512, 1024, 2048 bits),
le chiffrement et le déchiffrement de messages.
"""

import sympy
from backend.utils import gcd, mod_inverse, power

def generate_rsa_keys(bits: int = 512):
    """
    Génère une paire de clés RSA.
    - bits: Taille totale du module N en bits (512, 1024, 2048)
    """
    # Taille de p et q (la moitié de la taille totale en bits)
    half_bits = bits // 2
    
    # Bornes pour générer des nombres premiers de la bonne taille
    min_val = 2**(half_bits - 1)
    max_val = 2**half_bits - 1
    
    # Génération de p et q premiers
    p = sympy.randprime(min_val, max_val)
    q = sympy.randprime(min_val, max_val)
    
    # S'assurer que p et q sont distincts
    while p == q:
        q = sympy.randprime(min_val, max_val)
        
    N = p * q
    phi = (p - 1) * (q - 1)
    
    # Exposant public standard
    e = 65537
    # S'assurer que e est premier avec phi
    while gcd(e, phi) != 1:
        e += 2
        
    # Calcul de l'exposant privé d
    d = mod_inverse(e, phi)
    
    return {
        "p": p,
        "q": q,
        "N": N,
        "phi": phi,
        "e": e,
        "d": d
    }

def encrypt_message(message: str, e: int, N: int) -> dict:
    """
    Chiffre un message texte en utilisant la clé publique (e, N).
    """
    # Conversion du message texte en octets puis en entier
    msg_bytes = message.encode('utf-8')
    m_val = int.from_bytes(msg_bytes, byteorder='big')
    
    if m_val >= N:
        raise ValueError("Le message est trop long pour la taille de clé sélectionnée.")
        
    # Chiffrement : C = M^e mod N
    C = power(m_val, e, N)
    
    return {
        "M": m_val,
        "C": C
    }

def decrypt_message(C: int, d: int, N: int) -> dict:
    """
    Déchiffre un ciphertext C en utilisant la clé privée (d, N) et renvoie le texte clair.
    """
    # Déchiffrement : M = C^d mod N
    M = power(C, d, N)
    
    # Reconversion de l'entier en texte
    # Déterminer la longueur nécessaire en octets
    byte_len = (M.bit_length() + 7) // 8
    try:
        msg_bytes = M.to_bytes(byte_len, byteorder='big')
        message = msg_bytes.decode('utf-8')
    except Exception:
        message = "[Erreur de décodage UTF-8]"
        
    return {
        "M": M,
        "message": message
    }
