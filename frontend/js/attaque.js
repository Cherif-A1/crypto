/* ==========================================================================
   TP Cryptographie - Module Attaque Cyclique (Contrôleur JS)
   ========================================================================== */

// Fonctions d'arithmétique modulaire en pure JS pour les vérifications mathématiques
function gcd(a, b) {
  a = BigInt(a);
  b = BigInt(b);
  while (b !== 0n) {
    const temp = b;
    b = a % b;
    a = temp;
  }
  return a;
}

// Décomposition rapide des petits nombres pour calculer phi(N)
function factorize(n) {
  let temp = Number(n);
  let factors = [];
  let d = 2;
  while (temp > 1) {
    if (temp % d === 0) {
      factors.push(d);
      while (temp % d === 0) {
        temp = temp / d;
      }
    }
    d++;
    if (d * d > temp) {
      if (temp > 1) {
        factors.push(temp);
      }
      break;
    }
  }
  return factors;
}

function calculatePhi(n) {
  let num = Number(n);
  if (num <= 1) return 1n;
  let factors = factorize(num);
  let phi = num;
  for (let f of factors) {
    phi = phi * (f - 1) / f;
  }
  return BigInt(phi);
}

// Exponentiation modulaire rapide
function power(base, exp, mod) {
  let res = 1n;
  let b = BigInt(base) % BigInt(mod);
  let e = BigInt(exp);
  let m = BigInt(mod);
  while (e > 0n) {
    if (e % 2n === 1n) {
      res = (res * b) % m;
    }
    e = e / 2n;
    b = (b * b) % m;
  }
  return res;
}

document.addEventListener('DOMContentLoaded', () => {
  const btnAttack = document.getElementById('btn-attack');
  const btnGenerateParams = document.getElementById('btn-generate-params');
  const paramN = document.getElementById('param-N');
  const paramE = document.getElementById('param-e');
  const paramC = document.getElementById('param-C');
  
  const errorAttack = document.getElementById('error-attack');
  const attackIntro = document.getElementById('attack-intro');
  const attackResults = document.getElementById('attack-results');
  
  const resLength = document.getElementById('res-length');
  const resMessage = document.getElementById('res-message');
  const cycleViz = document.getElementById('cycle-viz');
  const tableIterationsBody = document.getElementById('table-iterations-body');

  // Forcer la saisie uniquement de chiffres et résoudre les problèmes de saisie clavier
  [paramN, paramE, paramC].forEach(input => {
    if (input) {
      input.addEventListener('input', (e) => {
        const cursorPosition = e.target.selectionStart;
        const originalLength = e.target.value.length;
        const cleanedValue = e.target.value.replace(/\D/g, '');
        e.target.value = cleanedValue;
        
        // Conserver la position du curseur
        const lengthDiff = originalLength - cleanedValue.length;
        if (cursorPosition !== null) {
          const newPos = Math.max(0, cursorPosition - lengthDiff);
          e.target.setSelectionRange(newPos, newPos);
        }
      });
    }
  });

  // Génération automatique de paramètres de test valides
  if (btnGenerateParams) {
    btnGenerateParams.addEventListener('click', () => {
      // Liste de petits nombres premiers pour un calcul instantané et convergent
      const primes = [11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 71, 73, 79];
      
      let pIdx = Math.floor(Math.random() * primes.length);
      let qIdx = Math.floor(Math.random() * primes.length);
      while (pIdx === qIdx) {
        qIdx = Math.floor(Math.random() * primes.length);
      }
      
      const p = primes[pIdx];
      const q = primes[qIdx];
      const N = p * q;
      const phi = (p - 1) * (q - 1);
      
      // Sélection d'un petit exposant public e premier avec phi(N)
      const candidates = [3, 5, 7, 11, 13, 17, 19, 23];
      let e = 65537;
      for (let cand of candidates) {
        if (gcd(cand, phi) === 1n) {
          e = cand;
          break;
        }
      }
      
      // Choix d'un message M d'origine valide et petit
      const M = Math.floor(Math.random() * (Math.min(N - 2, 50) - 5)) + 5;
      
      // Calcul du ciphertext C = M^e mod N
      const C = power(M, e, N);
      
      // Remplissage des inputs
      paramN.value = N;
      paramE.value = e;
      paramC.value = C.toString();
      
      // Réinitialisation des affichages
      attackResults.style.display = 'none';
      errorAttack.style.display = 'none';
      
      attackIntro.innerHTML = `
        <div class="alert alert-info" style="margin-bottom: 1.5rem; flex-direction: column; align-items: flex-start; gap: 0.5rem;">
          <div style="display: flex; align-items: center; gap: 0.5rem; font-weight: 600;">
            <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" class="lucide lucide-info"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>
            Paramètres générés avec succès !
          </div>
          <span style="font-size: 0.85rem; line-height: 1.5; opacity: 0.95;">
            • Nombres premiers secrets : <strong>p = ${p}</strong>, <strong>q = ${q}</strong>.<br>
            • Modulo public : <strong>N = ${N}</strong>.<br>
            • Indicateur d'Euler : <strong>&phi;(N) = ${phi}</strong>.<br>
            • Exposant choisi : <strong>e = ${e}</strong> (car PGCD(${e}, ${phi}) = 1).<br>
            • Message original : <strong>M = ${M}</strong>.<br>
            • Chiffré calculé : <strong>C = ${M}<sup>${e}</sup> mod ${N} = ${C}</strong>.
          </span>
        </div>
        <p>Les paramètres ont été chargés à gauche. Cliquez sur <strong>"Lancer l'Attaque Cyclique"</strong> pour observer mathématiquement l'extraction du message <strong>M = ${M}</strong> !</p>
      `;
      attackIntro.style.display = 'block';
    });
  }

  // Lancement de l'attaque cyclique
  btnAttack.addEventListener('click', async () => {
    errorAttack.style.display = 'none';
    
    const NVal = paramN.value;
    const eVal = paramE.value;
    const CVal = paramC.value;
    
    if (!NVal || !eVal || !CVal) {
      alert('Veuillez remplir tous les paramètres de l\'attaque.');
      return;
    }
    
    const nBig = BigInt(NVal);
    const eBig = BigInt(eVal);
    const cBig = BigInt(CVal);
    
    // VALIDATION 1 : Chiffré doit être strictement inférieur au modulo N
    if (cBig >= nBig) {
      errorAttack.innerHTML = `
        <div style="display: flex; align-items: center; gap: 0.5rem; font-weight: 600; width: 100%;">
          <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" class="lucide lucide-shield-alert"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/></svg>
          Erreur de validation mathématique
        </div>
        <span style="font-size: 0.85rem; line-height: 1.5; margin-top: 0.25rem;">
          Le chiffré <strong>C (${CVal})</strong> doit être strictement inférieur au modulo <strong>N (${NVal})</strong>.<br><br>
          <em>Pourquoi ?</em> Dans l'algorithme RSA, toutes les opérations de chiffrement successives sont réduites modulo N. Par conséquent, les valeurs de la suite C<sub>i</sub> seront toujours inférieures à N. Si votre point de départ C0 est supérieur ou égal à N, la suite ne pourra mathématiquement jamais revenir à sa valeur initiale, provoquant un dépassement d'itérations.
        </span>
      `;
      errorAttack.style.display = 'flex';
      return;
    }
    
    // VALIDATION 2 : Exposant e premier avec phi(N)
    if (nBig < 1000000n) {
      const phi = calculatePhi(Number(nBig));
      const g = gcd(eBig, phi);
      if (g !== 1n) {
        errorAttack.innerHTML = `
          <div style="display: flex; align-items: center; gap: 0.5rem; font-weight: 600; width: 100%;">
            <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" class="lucide lucide-shield-alert"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/></svg>
            Avertissement mathématique (Non-bijectivité)
          </div>
          <span style="font-size: 0.85rem; line-height: 1.5; margin-top: 0.25rem;">
            L'exposant <strong>e = ${eVal}</strong> n'est pas premier avec l'indicateur d'Euler estimé <strong>&phi;(N) = ${phi}</strong> (PGCD = ${g}).<br><br>
            <em>Pourquoi c'est un problème ?</em> Si e et &phi;(N) ne sont pas premiers entre eux, l'application d'exponentiation modulaire n'est plus une bijection (permutation) de l'ensemble &DoubleStruck; / N&DoubleStruck;. Le cycle peut donc se refermer sur des valeurs secondaires sans jamais repasser par votre chiffré initial C0, menant à un échec de l'attaque.
          </span>
        `;
        errorAttack.style.display = 'flex';
        return;
      }
    }
    
    try {
      const response = await fetch('/cyclic-attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          N: NVal,
          e: eVal,
          C: CVal
        })
      });
      
      const data = await response.json();
      
      if (!response.ok) {
        throw new Error(data.error || 'Erreur lors de l\'attaque cyclique.');
      }
      
      // Afficher les conteneurs de résultats
      attackIntro.style.display = 'none';
      attackResults.style.display = 'block';
      
      // Renseigner les KPI
      resLength.textContent = data.cycle_length;
      resMessage.textContent = data.recovered_message;
      
      const explainIterations = document.getElementById('explain-iterations');
      if (explainIterations) {
        explainIterations.textContent = data.cycle_length;
      }
      
      // Construire la visualisation du cycle
      const vizChain = data.iterations.map((it, idx) => {
        if (idx === data.iterations.length - 1) {
          return `<span style="color: var(--success); font-weight: bold;">(${it.val})</span>`;
        } else if (idx === data.iterations.length - 2) {
          return `<span style="color: var(--success); font-weight: bold; background-color: var(--success-light); padding: 2px 6px; border-radius: 4px; border: 1px dashed var(--success);">${it.val} [M]</span>`;
        } else if (idx === 0) {
          return `<span style="color: var(--primary); font-weight: bold;">${it.val} [C]</span>`;
        }
        return `<span>${it.val}</span>`;
      }).join(' <span style="color: var(--dark-light); font-weight: bold;">&rarr;</span> ');
      
      cycleViz.innerHTML = vizChain;
      
      // Remplir le tableau d'itérations
      tableIterationsBody.innerHTML = '';
      
      data.iterations.forEach((it) => {
        const tr = document.createElement('tr');
        
        if (it.step === data.cycle_length) {
          tr.className = 'highlight-cycle';
        }
        
        let calculationText = '';
        if (it.step === 0) {
          calculationText = 'Point de départ (0 chiffrement effectué)';
        } else {
          calculationText = `C<sub>${it.step}</sub> = (C<sub>${it.step-1}</sub>)<sup>${eVal}</sup> mod ${NVal}`;
        }
        
        let valueDisplay = it.val;
        if (it.step === 0) {
          valueDisplay += ' ➔ (Chiffré de départ C₀)';
        } else if (it.step === data.cycle_length - 1) {
          valueDisplay += ' ➔ (Message Clair Retrouvé M)';
        } else if (it.step === data.cycle_length) {
          valueDisplay += ' ➔ (Retour au Chiffré initial !)';
        }
        
        tr.innerHTML = `
          <td>${it.step}</td>
          <td style="font-family: var(--font-mono);">${valueDisplay}</td>
          <td>${calculationText}</td>
        `;
        
        tableIterationsBody.appendChild(tr);
      });
      
    } catch (err) {
      errorAttack.innerHTML = `
        <div style="display: flex; align-items: center; gap: 0.5rem; font-weight: 600;">
          <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" class="lucide lucide-shield-alert"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/></svg>
          Erreur d'exécution de l'attaque
        </div>
        <span style="font-size: 0.85rem; margin-top: 0.25rem;">${err.message}</span>
      `;
      errorAttack.style.display = 'flex';
      attackResults.style.display = 'none';
      attackIntro.style.display = 'block';
    }
  });
});
