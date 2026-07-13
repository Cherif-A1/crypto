# -*- coding: utf-8 -*-
"""
Serveur Flask Principal pour le TP de Cryptographie.
Gère les routes de l'API REST pour RSA, l'Attaque Cyclique et le Vote Homomorphe (Paillier).
"""

import os
from flask import Flask, request, jsonify
from flask_cors import CORS

# Imports des modules de cryptographie personnalisés
from backend.rsa import generate_rsa_keys, encrypt_message, decrypt_message
from backend.attack import run_cyclic_attack
from backend.vote import (
    init_vote_system,
    cast_voter_vote,
    verify_and_store_bulletin,
    get_urn_content,
    aggregate_ciphers,
    decrypt_final_result
)

app = Flask(__name__)
# Autoriser les requêtes cross-origin pour faciliter le développement déconnecté
CORS(app)

# ==========================================
# ROUTES MODULE 1 : RSA GRANDS NOMBRES
# ==========================================

@app.route('/generate-rsa', methods=['POST'])
def handle_generate_rsa():
    try:
        data = request.get_json() or {}
        bits = int(data.get('bits', 512))
        
        if bits not in [512, 1024, 2048]:
            return jsonify({"error": "Taille de clé invalide. Choisissez 512, 1024 ou 2048."}), 400
            
        keys = generate_rsa_keys(bits)
        
        # On convertit tout en chaîne pour éviter les dépassements de précision en JavaScript
        return jsonify({
            "p": str(keys["p"]),
            "q": str(keys["q"]),
            "N": str(keys["N"]),
            "phi": str(keys["phi"]),
            "e": str(keys["e"]),
            "d": str(keys["d"])
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/encrypt', methods=['POST'])
def handle_encrypt():
    try:
        data = request.get_json() or {}
        message = data.get('message')
        e = data.get('e')
        N = data.get('N')
        
        if not message or not e or not N:
            return jsonify({"error": "Paramètres requis: message, e, N"}), 400
            
        result = encrypt_message(message, int(e), int(N))
        
        return jsonify({
            "M": str(result["M"]),
            "C": str(result["C"])
        })
    except ValueError as val_err:
        return jsonify({"error": str(val_err)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/decrypt', methods=['POST'])
def handle_decrypt():
    try:
        data = request.get_json() or {}
        C = data.get('C')
        d = data.get('d')
        N = data.get('N')
        
        if not C or not d or not N:
            return jsonify({"error": "Paramètres requis: C, d, N"}), 400
            
        result = decrypt_message(int(C), int(d), int(N))
        
        return jsonify({
            "M": str(result["M"]),
            "message": result["message"]
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==========================================
# ROUTES MODULE 2 : ATTAQUE CYCLIQUE
# ==========================================

@app.route('/cyclic-attack', methods=['POST'])
def handle_cyclic_attack():
    try:
        data = request.get_json() or {}
        N = data.get('N')
        e = data.get('e')
        C = data.get('C')
        
        if not N or not e or not C:
            return jsonify({"error": "Paramètres requis: N, e, C"}), 400
            
        result = run_cyclic_attack(int(N), int(e), int(C))
        
        # Conversion en chaîne des itérations pour JavaScript
        serializable_iterations = [
            {"step": it["step"], "val": str(it["val"])}
            for it in result["iterations"]
        ]
        
        return jsonify({
            "cycle_length": result["cycle_length"],
            "recovered_message": str(result["recovered_message"]),
            "iterations": serializable_iterations
        })
    except ValueError as val_err:
        return jsonify({"error": str(val_err)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==========================================
# ROUTES MODULE 3 : VOTE HOMOMORPHE
# ==========================================

@app.route('/generate-paillier', methods=['POST'])
def handle_generate_paillier():
    try:
        sys_state = init_vote_system()
        
        # Préparer la réponse
        return jsonify({
            "paillier": {
                "p": str(sys_state["paillier"]["p"]),
                "q": str(sys_state["paillier"]["q"]),
                "n": str(sys_state["paillier"]["n"]),
                "g": str(sys_state["paillier"]["g"]),
                "lambda": str(sys_state["paillier"]["lambda"]),
                "mu": str(sys_state["paillier"]["mu"])
            },
            "voters_rsa": {
                str(v_id): {
                    "N": str(keys["N"]),
                    "e": str(keys["e"])
                } for v_id, keys in sys_state["voters_rsa"].items()
            }
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/encrypt-vote', methods=['POST'])
def handle_encrypt_vote():
    try:
        data = request.get_json() or {}
        voter_id = data.get('voter_id')
        vote = data.get('vote')
        
        if voter_id is None or vote is None:
            return jsonify({"error": "Paramètres requis: voter_id, vote"}), 400
            
        result = cast_voter_vote(int(voter_id), int(vote))
        
        return jsonify({
            "voter_id": result["voter_id"],
            "vote": result["vote"],
            "r": str(result["r"]),
            "cipher": str(result["cipher"]),
            "signature": str(result["signature"])
        })
    except ValueError as val_err:
        return jsonify({"error": str(val_err)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/verify-signature', methods=['POST'])
def handle_verify_signature():
    try:
        data = request.get_json() or {}
        voter_id = data.get('voter_id')
        cipher = data.get('cipher')
        signature = data.get('signature')
        
        if not voter_id or not cipher or not signature:
            return jsonify({"error": "Paramètres requis: voter_id, cipher, signature"}), 400
            
        is_valid = verify_and_store_bulletin(int(voter_id), int(cipher), int(signature))
        
        return jsonify({
            "valid": is_valid
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/urn', methods=['GET'])
def handle_get_urn():
    try:
        raw_urn = get_urn_content()
        serializable_urn = [
            {
                "id": b["id"],
                "cipher": str(b["cipher"]),
                "signature": str(b["signature"])
            } for b in raw_urn
        ]
        return jsonify(serializable_urn)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/aggregate', methods=['POST'])
def handle_aggregate():
    try:
        C_total = aggregate_ciphers()
        return jsonify({
            "C_total": str(C_total)
        })
    except ValueError as val_err:
        return jsonify({"error": str(val_err)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/decrypt-result', methods=['POST'])
def handle_decrypt_result():
    try:
        result = decrypt_final_result()
        return jsonify({
            "M": str(result["M"]),
            "yes": result["yes"],
            "no": result["no"]
        })
    except ValueError as val_err:
        return jsonify({"error": str(val_err)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# Lancement du serveur
if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    print(f"Lancement du serveur Flask sur http://0.0.0.0:{port}")
    app.run(host='0.0.0.0', port=port, debug=True)
