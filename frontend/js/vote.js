// État global du vote
let paillierKeys = null;
let voterStates = {
  1: { voted: false, vote: null, r: null, cipher: null, signature: null, verified: false },
  2: { voted: false, vote: null, r: null, cipher: null, signature: null, verified: false },
  3: { voted: false, vote: null, r: null, cipher: null, signature: null, verified: false }
};

document.addEventListener('DOMContentLoaded', () => {
  const btnGenPaillier = document.getElementById('btn-gen-paillier');
  const paillierKeysResult = document.getElementById('paillier-keys-result');
  const votersSection = document.getElementById('voters-section');
  const urnSection = document.getElementById('urn-section');
  const urnJsonContent = document.getElementById('urn-json-content');
  const btnAggregate = document.getElementById('btn-aggregate');
  const tallySection = document.getElementById('tally-section');
  const btnDecryptTotal = document.getElementById('btn-decrypt-total');
  const decryptTotalResults = document.getElementById('decrypt-total-results');

  // Sélecteurs de mode de scrutin
  const modeClassic = document.getElementById('mode-classic');
  const modeAnonymous = document.getElementById('mode-anonymous');
  const step2TitleText = document.getElementById('step-2-title-text');
  const step2DescText = document.getElementById('step-2-description-text');
  const modeDesc = document.getElementById('mode-description');

  async function updateModeUI() {
    const isAnonymous = modeAnonymous && modeAnonymous.checked;
    
    if (isAnonymous) {
      if (step2TitleText) step2TitleText.textContent = "Saisie des Votes Anonymes (Sans Signature)";
      if (step2DescText) step2DescText.textContent = "Chaque électeur effectue son choix de vote (1 pour OUI, 0 pour NON). Le bulletin est chiffré localement avec un facteur aléatoire r pour assurer la protection du vote, puis transmis directement à l'urne de manière 100% anonyme sans aucune signature ni identification.";
      if (modeDesc) modeDesc.textContent = "Mode anonyme : Aucune clé RSA n'est requise ni générée pour signer le bulletin. Les choix sont totalement anonymes et ne contiennent aucun lien d'identité, garantissant une protection maximale.";
    } else {
      if (step2TitleText) step2TitleText.textContent = "Saisie des Votes et Signatures Électroniques";
      if (step2DescText) step2DescText.textContent = "Chaque électeur effectue son choix de vote (1 pour OUI, 0 pour NON). Le bulletin est chiffré localement avec un facteur aléatoire r pour assurer la protection du vote, puis signé électroniquement avec sa clé RSA pour prouver son éligibilité.";
      if (modeDesc) modeDesc.textContent = "Mode classique : Les bulletins sont chiffrés avec Paillier puis signés avec la clé RSA de chaque électeur pour prouver son identité et son droit de vote.";
    }

    try {
      // Réinitialiser le ballot box sur le serveur
      await fetch('/reset-ballots', { method: 'POST' });
    } catch (e) {
      console.error("Erreur de réinitialisation de l'urne sur le serveur", e);
    }
    
    // Réinitialiser l'IHM des électeurs
    resetVoterUI();
  }

  if (modeClassic) modeClassic.addEventListener('change', updateModeUI);
  if (modeAnonymous) modeAnonymous.addEventListener('change', updateModeUI);
  
  // 1. Génération des clés
  btnGenPaillier.addEventListener('click', async () => {
    try {
      const response = await fetch('/generate-paillier', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });
      
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Erreur d\'initialisation');
      
      paillierKeys = data.paillier;
      
      // Afficher les clés
      document.getElementById('p-keys-pq').textContent = `p = ${data.paillier.p}\nq = ${data.paillier.q}`;
      document.getElementById('p-keys-n').textContent = data.paillier.n;
      document.getElementById('p-keys-g').textContent = data.paillier.g;
      document.getElementById('p-keys-lambda').textContent = data.paillier.lambda;
      document.getElementById('p-keys-mu').textContent = data.paillier.mu;
      
      paillierKeysResult.style.display = 'block';
      votersSection.style.display = 'block';
      
      // Réinitialiser le mode de scrutin à classique par défaut lors de la régénération des clés
      if (modeClassic) modeClassic.checked = true;
      if (step2TitleText) step2TitleText.textContent = "Saisie des Votes et Signatures Électroniques";
      if (step2DescText) step2DescText.textContent = "Chaque électeur effectue son choix de vote (1 pour OUI, 0 pour NON). Le bulletin est chiffré localement avec un facteur aléatoire r pour assurer la protection du vote, puis signé électroniquement avec sa clé RSA pour prouver son éligibilité.";
      if (modeDesc) modeDesc.textContent = "Mode classique : Les bulletins sont chiffrés avec Paillier puis signés avec la clé RSA de chaque électeur pour prouver son identité et son droit de vote.";

      // Réinitialiser les électeurs
      resetVoterUI();
      
      paillierKeysResult.scrollIntoView({ behavior: 'smooth' });
      
    } catch (err) {
      alert(err.message);
    }
  });

  // 4. Agrégation Homomorphe
  btnAggregate.addEventListener('click', async () => {
    try {
      const response = await fetch('/aggregate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });
      
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Erreur d\'agrégation');
      
      document.getElementById('res-cipher-total').textContent = data.C_total;
      
      tallySection.style.display = 'block';
      decryptTotalResults.style.display = 'none'; // Réinitialiser le résultat du dépouillement
      
      tallySection.scrollIntoView({ behavior: 'smooth' });
      
    } catch (err) {
      alert(err.message);
    }
  });

  // 5. Dépouillement
  btnDecryptTotal.addEventListener('click', async () => {
    try {
      const response = await fetch('/decrypt-result', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });
      
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Erreur de dépouillement');
      
      document.getElementById('tally-yes').textContent = data.yes;
      document.getElementById('tally-no').textContent = data.no;
      
      document.getElementById('math-decrypt-total-val').innerHTML = `
        Somme M = L(C<sub>total</sub><sup>&lambda;</sup> mod n<sup>2</sup>) &times; &mu; mod n<br><br>
        M = ${data.M} (Total des votes OUI)<br>
        OUI = ${data.yes} | NON = ${data.no}
      `;
      
      decryptTotalResults.style.display = 'block';
      decryptTotalResults.scrollIntoView({ behavior: 'smooth' });
      
    } catch (err) {
      alert(err.message);
    }
  });
});

// Réinitialise l'IHM des électeurs
function resetVoterUI() {
  voterStates = {
    1: { voted: false, vote: null, r: null, cipher: null, signature: null, verified: false },
    2: { voted: false, vote: null, r: null, cipher: null, signature: null, verified: false },
    3: { voted: false, vote: null, r: null, cipher: null, signature: null, verified: false }
  };
  
  for (let i = 1; i <= 3; i++) {
    const card = document.getElementById(`voter-${i}-card`);
    card.className = 'voter-card';
    
    const badge = document.getElementById(`voter-${i}-badge`);
    badge.className = 'vote-badge pending';
    badge.textContent = 'En attente';
    
    document.getElementById(`voter-${i}-controls`).style.display = 'flex';
    document.getElementById(`voter-${i}-details`).style.display = 'none';
  }
  
  document.getElementById('urn-section').style.display = 'none';
  document.getElementById('tally-section').style.display = 'none';
}

// Effectuer un vote pour l'électeur voterId
async function castVote(voterId, value) {
  try {
    const isAnonymous = document.getElementById('mode-anonymous') && document.getElementById('mode-anonymous').checked;

    // Étape 2 : Chiffrement du vote
    const response = await fetch('/encrypt-vote', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        voter_id: voterId,
        vote: value,
        anonymous: isAnonymous
      })
    });
    
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Erreur de vote');
    
    // Enregistrer l'état
    voterStates[voterId].voted = true;
    voterStates[voterId].vote = value;
    voterStates[voterId].r = data.r;
    voterStates[voterId].cipher = data.cipher;
    voterStates[voterId].signature = data.signature;
    
    // Mettre à jour l'IHM
    const card = document.getElementById(`voter-${voterId}-card`);
    card.classList.add('voted');
    
    const badge = document.getElementById(`voter-${voterId}-badge`);
    badge.className = `vote-badge ${value === 1 ? 'yes' : 'no'}`;
    badge.textContent = value === 1 ? 'Voté OUI' : 'Voté NON';
    
    document.getElementById(`voter-${voterId}-controls`).style.display = 'none';
    
    // Étape 3 : Signature & Vérification automatique
    const verifResponse = await fetch('/verify-signature', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        voter_id: voterId,
        cipher: data.cipher,
        signature: data.signature,
        anonymous: isAnonymous
      })
    });
    
    const verifData = await verifResponse.json();
    voterStates[voterId].verified = verifData.valid;
    
    const details = document.getElementById(`voter-${voterId}-details`);
    document.getElementById(`voter-${voterId}-r`).textContent = data.r;
    document.getElementById(`voter-${voterId}-cipher`).textContent = data.cipher;

    const sigContainer = document.getElementById(`voter-${voterId}-sig-container`);
    if (isAnonymous) {
      if (sigContainer) sigContainer.style.display = 'none';
    } else {
      if (sigContainer) sigContainer.style.display = 'block';
      document.getElementById(`voter-${voterId}-sig`).textContent = data.signature;
    }
    
    const verifLabel = document.getElementById(`voter-${voterId}-verif`);
    if (isAnonymous) {
      verifLabel.innerHTML = '<span style="color: var(--success);">✔ Bulletin anonyme enregistré avec succès</span>';
    } else {
      if (verifData.valid) {
        verifLabel.innerHTML = '<span style="color: var(--success);">✔ Signature RSA Vérifiée (Valide)</span>';
      } else {
        verifLabel.innerHTML = '<span style="color: var(--danger);">✘ Signature RSA Invalide</span>';
      }
    }
    
    details.style.display = 'block';
    
    // Vérifier si tout le monde a voté pour mettre à jour l'urne
    checkAllVoted();
    
  } catch (err) {
    alert(err.message);
  }
}

// Vérifier si tous les électeurs ont voté
async function checkAllVoted() {
  const allVoted = voterStates[1].voted && voterStates[2].voted && voterStates[3].voted;
  if (allVoted) {
    // Charger le contenu de l'urne
    updateUrnUI();
  }
}

// Récupérer le JSON de l'urne et l'afficher
async function updateUrnUI() {
  try {
    // On simule ou on appelle le serveur pour obtenir l'état de l'urne
    // Les votes sont stockés sur le serveur
    const response = await fetch('/aggregate', {
      method: 'GET' // Juste pour voir l'urne ou similaire, mais aggregate POST renvoie aussi l'état ou on peut l'intégrer
    });
    
    // En fait, on peut juste récupérer l'urne en faisant un GET ou en faisant partie de la réponse de l'agrégation.
    // Ajoutons un endpoint simple pour récupérer l'urne, ou de manière simple, le serveur renvoie l'urne lors de l'enregistrement de chaque vote.
    // Faisons une route simple ou simulons la lecture depuis le serveur.
    // L'idéal est de faire un appel à une route GET /urn
    const urnResponse = await fetch('/urn');
    const urnData = await urnResponse.json();
    
    document.getElementById('urn-json-content').textContent = JSON.stringify(urnData, null, 2);
    document.getElementById('urn-section').style.display = 'block';
    document.getElementById('urn-section').scrollIntoView({ behavior: 'smooth' });
    
  } catch (err) {
    console.error('Erreur de lecture de l\'urne', err);
  }
}
