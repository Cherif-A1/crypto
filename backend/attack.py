# -*- coding: utf-8 -*-
"""
Module d'Attaque Cyclique pour le TP de Cryptographie.
Simule et démontre mathématiquement l'attaque cyclique sur de petits paramètres RSA.
"""

from backend.utils import power

def run_cyclic_attack(N: int, e: int, C: int, max_steps: int = 5000) -> dict:
    """
    Applique l'attaque cyclique sur le ciphertext C.
    Calcule successivement C_1 = C^e mod N, C_2 = C_1^e mod N... jusqu'à retrouver C.
    """
    iterations = []
    iterations.append({"step": 0, "val": C})
    
    current = power(C, e, N)
    step = 1
    iterations.append({"step": step, "val": current})
    
    while current != C and step < max_steps:
        current = power(current, e, N)
        step += 1
        iterations.append({"step": step, "val": current})
        
    if step >= max_steps:
        raise ValueError(f"L'attaque a dépassé la limite de {max_steps} étapes sans converger.")
        
    # Le message retrouvé est l'avant-dernier élément du cycle (C_{k-1})
    recovered_message = iterations[-2]["val"]
    
    return {
        "cycle_length": step,
        "recovered_message": recovered_message,
        "iterations": iterations
    }
