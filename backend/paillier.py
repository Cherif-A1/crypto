# -*- coding: utf-8 -*-
"""
Module Paillier pour le TP de Cryptographie.
Implémente le cryptosystème homomorphe additif de Paillier.
"""

import sympy
import random
from backend.utils import lcm, mod_inverse, power, gcd

def generate_paillier_keys(bits: int = 128) -> dict:
    """
    Génère les clés publique et privée de Paillier.
    - bits: Taille de chaque nombre premier p et q (128 bits par défaut)
    """
    min_val = 2**(bits - 1)
    max_val = 2**bits - 1
    
    p = sympy.randprime(min_val, max_val)
    q = sympy.randprime(min_val, max_val)
    
    while p == q:
        q = sympy.randprime(min_val, max_val)
        
    n = p * q
    n2 = n * n
    
    # Choix standard du générateur g = n + 1
    g = n + 1
    
    # Calcul de la clé privée lambda
    lambda_val = lcm(p - 1, q - 1)
    
    # Calcul de mu = (L(g^lambda mod n^2))^-1 mod n
    g_lambda = power(g, lambda_val, n2)
    L_g_lambda = (g_lambda - 1) // n
    mu = mod_inverse(L_g_lambda, n)
    
    return {
        "p": p,
        "q": q,
        "n": n,
        "g": g,
        "lambda": lambda_val,
        "mu": mu
    }

def encrypt_paillier(m: int, n: int, g: int) -> tuple:
    """
    Chiffre un message m sous le système Paillier.
    Sélectionne un facteur aléatoire r premier avec n.
    Renvoie le ciphertext C et l'aléa r choisi.
    """
    n2 = n * n
    
    # Choisir r aléatoire premier avec n
    while True:
        r = random.randint(2, n - 1)
        if gcd(r, n) == 1:
            break
            
    # Calcul de C = (g^m * r^n) mod n^2
    term1 = power(g, m, n2)
    term2 = power(r, n, n2)
    C = (term1 * term2) % n2
    
    return C, r

def decrypt_paillier(C: int, lambda_val: int, mu: int, n: int) -> int:
    """
    Déchiffre un ciphertext Paillier C à l'aide de la clé privée (lambda, mu, n).
    """
    n2 = n * n
    u = power(C, lambda_val, n2)
    L_u = (u - 1) // n
    M = (L_u * mu) % n
    return M
