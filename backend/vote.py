# -*- coding: utf-8 -*-
"""
Module Vote pour le TP de Cryptographie.
Gère l'intégration complète du protocole de vote homomorphe.
Associe le chiffrement Paillier à des signatures de bulletins en RSA.
"""

import sympy
from backend.utils import gcd, mod_inverse, power
from backend.paillier import generate_paillier_keys, encrypt_paillier, decrypt_paillier

# État global en mémoire pour le serveur Flask
_active_paillier = None
_voter_rsa_keys = {}  # {1: {"e":..., "d":..., "N":...}, 2: ..., 3: ...}
_ballot_box = []      # [{"id": 1, "cipher": "...", "signature": "..."}, ...]

def init_vote_system():
    """
    Initialise l'élection : génère les clés de Paillier et 3 paires de clés RSA pour les électeurs.
    Vise des clés RSA rapides (512 bits) adaptées à l'évaluation pédagogique.
    """
    global _active_paillier, _voter_rsa_keys, _ballot_box
    
    # 1. Génération des clés de Paillier (128 bits pour chaque prime)
    _active_paillier = generate_paillier_keys(128)
    
    # 2. Génération de clés RSA rapides pour chacun des 3 électeurs
    _voter_rsa_keys = {}
    for voter_id in [1, 2, 3]:
        # Clé RSA de 256 bits pour être ultra-rapide en TP
        p = sympy.randprime(2**127, 2**128 - 1)
        q = sympy.randprime(2**127, 2**128 - 1)
        while p == q:
            q = sympy.randprime(2**127, 2**128 - 1)
            
        N = p * q
        phi = (p - 1) * (q - 1)
        
        e = 65537
        while gcd(e, phi) != 1:
            e += 2
            
        d = mod_inverse(e, phi)
        
        _voter_rsa_keys[voter_id] = {
            "e": e,
            "d": d,
            "N": N
        }
        
    # 3. Réinitialiser l'urne virtuelle
    _ballot_box = []
    
    return {
        "paillier": {
            "p": _active_paillier["p"],
            "q": _active_paillier["q"],
            "n": _active_paillier["n"],
            "g": _active_paillier["g"],
            "lambda": _active_paillier["lambda"],
            "mu": _active_paillier["mu"]
        },
        "voters_rsa": {
            v_id: {"N": keys["N"], "e": keys["e"]}
            for v_id, keys in _voter_rsa_keys.items()
        }
    }

def cast_voter_vote(voter_id: int, vote: int) -> dict:
    """
    Chiffre le vote (1 ou 0) de l'électeur, puis le signe avec sa clé privée RSA.
    """
    global _active_paillier, _voter_rsa_keys
    
    if _active_paillier is None:
        raise ValueError("Le système électoral n'est pas initialisé.")
        
    if voter_id not in [1, 2, 3]:
        raise ValueError("Électeur inconnu.")
        
    if vote not in [0, 1]:
        raise ValueError("Vote invalide. Doit être 0 (NON) ou 1 (OUI).")
        
    # Étape 1 : Chiffrement Paillier
    n = _active_paillier["n"]
    g = _active_paillier["g"]
    cipher, r = encrypt_paillier(vote, n, g)
    
    # Étape 2 : Signature RSA
    rsa_key = _voter_rsa_keys[voter_id]
    signature = power(cipher, rsa_key["d"], rsa_key["N"])
    
    return {
        "voter_id": voter_id,
        "vote": vote,
        "r": r,
        "cipher": cipher,
        "signature": signature
    }

def verify_and_store_bulletin(voter_id: int, cipher: int, signature: int) -> bool:
    """
    Vérifie la signature RSA du bulletin et le dépose dans l'urne si elle est correcte.
    """
    global _voter_rsa_keys, _ballot_box
    
    if voter_id not in _voter_rsa_keys:
        return False
        
    rsa_key = _voter_rsa_keys[voter_id]
    
    # Vérification signature : signature^e mod N === cipher
    verified_val = power(signature, rsa_key["e"], rsa_key["N"])
    is_valid = (verified_val == cipher)
    
    if is_valid:
        # Éviter les doublons
        # On supprime un bulletin précédent éventuel de cet électeur
        _ballot_box = [b for b in _ballot_box if b["id"] != voter_id]
        
        # Enregistrer le nouveau bulletin
        _ballot_box.append({
            "id": voter_id,
            "cipher": cipher,
            "signature": signature
        })
        
    return is_valid

def get_urn_content() -> list:
    """Renvoie les bulletins chiffrés et signés stockés dans l'urne."""
    global _ballot_box
    return _ballot_box

def aggregate_ciphers() -> int:
    """
    Effectue l'agrégation homomorphe : C_total = C1 * C2 * C3 mod n^2.
    """
    global _active_paillier, _ballot_box
    
    if _active_paillier is None:
        raise ValueError("Le système de vote n'est pas initialisé.")
        
    if len(_ballot_box) < 3:
        raise ValueError(f"Urne incomplète. Bulletins présents: {len(_ballot_box)}/3.")
        
    n2 = _active_paillier["n"] * _active_paillier["n"]
    
    # Multiplication mod n^2
    C_total = 1
    for ballot in _ballot_box:
        C_total = (C_total * ballot["cipher"]) % n2
        
    return C_total

def decrypt_final_result() -> dict:
    """
    Déchiffre uniquement le produit agrégé C_total pour en déduire les totaux.
    """
    global _active_paillier
    
    C_total = aggregate_ciphers()
    
    n = _active_paillier["n"]
    lambda_val = _active_paillier["lambda"]
    mu = _active_paillier["mu"]
    
    # Déchiffrement Paillier standard
    M = decrypt_paillier(C_total, lambda_val, mu, n)
    
    yes_votes = M
    no_votes = 3 - yes_votes
    
    return {
        "M": M,
        "yes": yes_votes,
        "no": no_votes
    }
