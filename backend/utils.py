# -*- coding: utf-8 -*-
"""
Module d'utilitaires mathématiques pour le TP de Cryptographie.
Contient les implémentations pures en Python des algorithmes d'arithmétique modulaire.
"""

def gcd(a: int, b: int) -> int:
    """Calcul du Plus Grand Commun Diviseur (PGCD) de deux nombres."""
    while b != 0:
        a, b = b, a % b
    return a

def lcm(a: int, b: int) -> int:
    """Calcul du Plus Petit Commun Multiple (PPCM) de deux nombres."""
    if a == 0 or b == 0:
        return 0
    return abs(a * b) // gcd(a, b)

def mod_inverse(a: int, m: int) -> int:
    """
    Calcul de l'inverse modulaire de 'a' modulo 'm' via l'Algorithme d'Euclide Étendu.
    Résout l'équation : a * x ≡ 1 mod m
    """
    m0 = m
    y, x = 0, 1
    if m == 1:
        return 0
    while a > 1:
        q = a // m
        t = m
        m = a % m
        a = t
        t = y
        y = x - q * y
        x = t
    if x < 0:
        x += m0
    return x

def power(base: int, exp: int, mod: int) -> int:
    """
    Exponentiation modulaire rapide : (base^exp) % mod.
    Algorithme de mise au carré répété (square-and-multiply).
    """
    res = 1
    base = base % mod
    while exp > 0:
        if exp % 2 == 1:
            res = (res * base) % mod
        exp = exp // 2
        base = (base * base) % mod
    return res
