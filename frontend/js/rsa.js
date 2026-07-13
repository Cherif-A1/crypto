document.addEventListener('DOMContentLoaded', () => {
  const btnGenerate = document.getElementById('btn-generate');
  const btnEncrypt = document.getElementById('btn-encrypt');
  const btnDecrypt = document.getElementById('btn-decrypt');
  
  const keySizeSelect = document.getElementById('key-size');
  const loaderGenerate = document.getElementById('loader-generate');
  const errorGenerate = document.getElementById('error-generate');
  
  const keysResult = document.getElementById('keys-result');
  const keyP = document.getElementById('key-p');
  const keyQ = document.getElementById('key-q');
  const keyN = document.getElementById('key-N');
  const keyPhi = document.getElementById('key-phi');
  const keyE = document.getElementById('key-e');
  const keyD = document.getElementById('key-d');
  
  const panelCrypto = document.getElementById('panel-crypto');
  
  const msgInput = document.getElementById('msg-input');
  const cipherOutputArea = document.getElementById('cipher-output-area');
  const msgNumeric = document.getElementById('msg-numeric');
  const msgCipher = document.getElementById('msg-cipher');
  const mathEncryptExpr = document.getElementById('math-encrypt-expr');
  
  const cipherInput = document.getElementById('cipher-input');
  const plainOutputArea = document.getElementById('plain-output-area');
  const plainNumeric = document.getElementById('plain-numeric');
  const plainText = document.getElementById('plain-text');
  const mathDecryptExpr = document.getElementById('math-decrypt-expr');

  // État local de la clé
  let currentKeys = null;

  // 1. Génération des clés
  btnGenerate.addEventListener('click', async () => {
    // Réinitialisation
    loaderGenerate.style.display = 'block';
    errorGenerate.style.display = 'none';
    keysResult.style.display = 'none';
    panelCrypto.style.display = 'none';
    cipherOutputArea.style.display = 'none';
    plainOutputArea.style.display = 'none';
    
    const keySize = keySizeSelect.value;
    
    try {
      const response = await fetch('/generate-rsa', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ bits: parseInt(keySize, 10) })
      });
      
      const data = await response.json();
      
      if (!response.ok) {
        throw new Error(data.error || 'Erreur lors de la génération des clés.');
      }
      
      currentKeys = data;
      
      // Affichage des valeurs
      keyP.textContent = data.p;
      keyQ.textContent = data.q;
      keyN.textContent = data.N;
      keyPhi.textContent = data.phi;
      keyE.textContent = data.e;
      keyD.textContent = data.d;
      
      // Préremplir le champ de décryptage
      cipherInput.value = '';
      
      // Afficher les conteneurs
      loaderGenerate.style.display = 'none';
      keysResult.style.display = 'block';
      panelCrypto.style.display = 'block';
      
      // Scroll vers les résultats
      keysResult.scrollIntoView({ behavior: 'smooth' });
      
    } catch (err) {
      loaderGenerate.style.display = 'none';
      errorGenerate.textContent = err.message;
      errorGenerate.style.display = 'flex';
    }
  });

  // 2. Chiffrement
  btnEncrypt.addEventListener('click', async () => {
    if (!currentKeys) return;
    
    const message = msgInput.value;
    if (!message) {
      alert('Veuillez saisir un message à chiffrer.');
      return;
    }
    
    try {
      const response = await fetch('/encrypt', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: message,
          e: currentKeys.e,
          N: currentKeys.N
        })
      });
      
      const data = await response.json();
      
      if (!response.ok) {
        throw new Error(data.error || 'Erreur lors du chiffrement.');
      }
      
      msgNumeric.textContent = data.M;
      msgCipher.textContent = data.C;
      
      // Mettre à jour l'équation mathématique
      mathEncryptExpr.innerHTML = `C = M<sup>e</sup> mod N<br><br>C = ${data.M}<sup>${currentKeys.e}</sup> mod ${currentKeys.N}<br><br>C = ${data.C}`;
      
      // Remplir automatiquement le champ de déchiffrement pour la démo
      cipherInput.value = data.C;
      
      cipherOutputArea.style.display = 'block';
      
    } catch (err) {
      alert(err.message);
    }
  });

  // 3. Déchiffrement
  btnDecrypt.addEventListener('click', async () => {
    if (!currentKeys) return;
    
    const cipherVal = cipherInput.value;
    if (!cipherVal) {
      alert('Veuillez saisir un ciphertext à déchiffrer.');
      return;
    }
    
    try {
      const response = await fetch('/decrypt', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          C: cipherVal,
          d: currentKeys.d,
          N: currentKeys.N
        })
      });
      
      const data = await response.json();
      
      if (!response.ok) {
        throw new Error(data.error || 'Erreur lors du déchiffrement.');
      }
      
      plainNumeric.textContent = data.M;
      plainText.textContent = data.message;
      
      // Mettre à jour l'équation mathématique
      mathDecryptExpr.innerHTML = `M = C<sup>d</sup> mod N<br><br>M = ${cipherVal}<sup>${currentKeys.d}</sup> mod ${currentKeys.N}<br><br>M = ${data.M}<br>Message décodé : "${data.message}"`;
      
      plainOutputArea.style.display = 'block';
      
    } catch (err) {
      alert(err.message);
    }
  });
});
