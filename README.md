# TP de Cryptographie Avancée : RSA, Attaque Cyclique & Vote Homomorphe (Paillier)

Ce projet est une application web éducative complète, moderne et interactive conçue pour un **Travaux Pratiques (TP) Universitaire de Cryptographie**. 
Il permet de démontrer de manière pratique et visuelle trois grands concepts théoriques :
1. **Module 1 : Chiffrement RSA avec les Grands Nombres** (Génération de clés de 512, 1024, et 2048 bits, chiffrement/déchiffrement et décomposition mathématique).
2. **Module 2 : Attaque Cyclique sur RSA** (Simulation d'une attaque par recherche de cycle d'exponentiation sur petits paramètres éducatifs).
3. **Module 3 : Vote Électronique Homomorphe (Protocole de Paillier)** (Scrutin à 3 électeurs avec signature RSA des bulletins chiffrés, agrégation homomorphe additive et dépouillement anonyme).

---

## 📁 Structure du Projet

L'application est divisée en deux parties autonomes et propres :

```text
Projet-Cryptographie/
├── backend/                  # Implémentation pure Python / Flask (Idéal pour l'évaluation universitaire)
│   ├── app.py                # Point d'entrée de l'API Flask
│   ├── rsa.py                # Algorithmes de génération, chiffrement & déchiffrement RSA
│   ├── paillier.py           # Cryptosystème de Paillier (homomorphe additif)
│   ├── attack.py             # Algorithme de l'attaque cyclique par point fixe
│   ├── vote.py               # Orchestration du protocole de vote et des signatures RSA
│   ├── utils.py              # Fonctions arithmétiques pures (gcd, lcm, mod_inverse, power)
│   └── requirements.txt      # Dépendances Python nécessaires
│
├── frontend/                 # Interface Web réactive (HTML5 / CSS3 / Vanilla JavaScript)
│   ├── index.html            # Page d'accueil générale
│   ├── rsa.html              # Interface du Module 1 (RSA Grands Nombres)
│   ├── attaque.html          # Interface du Module 2 (Attaque Cyclique RSA)
│   ├── vote.html             # Interface du Module 3 (Scrutin Homomorphe)
│   ├── css/
│   │   └── style.css         # Stylesheets modernes, responsives avec animations et schémas SVG
│   └── js/
│       ├── rsa.js            # Contrôleur JS pour les fonctions RSA
│       ├── attaque.js        # Contrôleur JS pour l'attaque cyclique
│       └── vote.js           # Contrôleur JS pour le protocole de vote de Paillier
│
├── server.ts                 # Serveur d'exécution Node.js / Express (pour exécution de démo immédiate)
├── package.json              # Gestion des dépendances de la démo Node.js
└── README.md                 # Ce guide de documentation
```

---

## 🛠️ Installation et Exécution

Vous avez le choix entre **deux modes d'exécution** :
1. **L'exécution via Python / Flask** (recommandée pour la validation académique de votre TP).
2. **L'exécution via Node.js / Express** (démo immédiate intégrée).

### Option 1 : Exécution native en Python (Recommandé)

#### Prérequis
- Python 3.8 ou version supérieure installé.

#### Installation des dépendances
1. Ouvrez un terminal dans le répertoire racine du projet.
2. Installez les paquets requis à l'aide de `pip` :
   ```bash
   pip install -r backend/requirements.txt
   ```

#### Lancement du serveur Python
Exécutez le script principal de l'API :
```bash
python backend/app.py
```
Le serveur démarre sur le port `5000` (`http://localhost:5000`).

#### Consultation de l'application
Pour utiliser l'interface graphique avec le backend Python, vous pouvez simplement ouvrir le fichier `frontend/index.html` directement dans votre navigateur web, ou le servir avec un serveur web local simple :
```bash
# Exemple avec Python (dans le dossier frontend/)
cd frontend
python -m http.server 3000
```
Ouvrez ensuite `http://localhost:3000` dans votre navigateur.

---

### Option 2 : Exécution via Node.js / Express (Démo Immédiate)

Le projet contient un serveur asynchrone Express écrit en TypeScript (`server.ts`) qui reproduit l'intégralité de l'API cryptographique de manière performante.

#### Lancement
1. Installez les paquets de la plateforme :
   ```bash
   npm install
   ```
2. Démarrez le serveur de développement :
   ```bash
   npm run dev
   ```
L'application est accessible immédiatement sur le port `3000` (`http://localhost:3000`).

---

## 🧠 Description Mathématique des Modules

### 🔐 Module 1 : RSA Grands Nombres
- **Génération** : Recherche de nombres premiers géants $p$ et $q$ via des algorithmes probabilistes optimisés. Calcul du module public $N = p \times q$ et de l'indicateur d'Euler $\phi(N) = (p-1)(q-1)$. Inversion modulaire de $e = 65537$ modulo $\phi(N)$ pour déterminer l'exposant privé $d$.
- **Chiffrement** : $C = M^e \pmod N$.
- **Déchiffrement** : $M = C^d \pmod N$.

### ⚡ Module 2 : Attaque Cyclique RSA
L'attaque exploite l'ordre de la permutation induite par $e$ modulo $N$. En ré-encryptant successivement le ciphertext $C$, on obtient une suite périodique :
$$C_0 = C, \quad C_1 = C^e \pmod N, \quad C_2 = C_1^e \pmod N, \quad \dots$$
Dès que $C_k = C$, on stoppe. L'avant-dernière itération correspond au message d'origine :
$$M = C_{k-1} \pmod N$$

### 🗳️ Module 3 : Vote Homomorphe (Paillier & RSA)
- **Probabiliste** : Chaque électeur crypte son vote $m_i \in \{0, 1\}$ avec un facteur d'aléa unique $r_i$ :
  $$C_i = g^{m_i} \cdot r_i^n \pmod{n^2}$$
- **Authentification** : Le bulletin chiffré $C_i$ est signé à l'aide de la clé privée RSA de l'électeur pour prouver son éligibilité.
- **Agrégation** : Le produit des bulletins chiffrés correspond à la somme des votes clairs :
  $$C_{\text{total}} = C_1 \times C_2 \times C_3 \pmod{n^2} = g^{(m_1+m_2+m_3)} \cdot (r_1 \cdot r_2 \cdot r_3)^n \pmod{n^2}$$
- **Dépouillement** : Le décryptage de $C_{\text{total}}$ à l'aide de la clé privée de Paillier donne directement $M = m_1 + m_2 + m_3$ (nombre de votes "OUI"). La confidentialité de chaque choix individuel reste **mathématiquement garantie**.
