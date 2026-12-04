import { encryptForGroup, encryptForRecipient, decryptAndVerify, decryptGroupAndVerify } from './crypto';

// As funções de crypto.js são assíncronas (usam crypto.subtle). É obrigatório
// aguardar (await) o resultado: postMessage de uma Promise lança DataCloneError.
self.onmessage = async (e) => {
  const { id, method, args } = e.data;
  try {
    let result;
    switch (method) {
      case 'encryptForRecipient':
        result = await encryptForRecipient(...args);
        break;
      case 'encryptForGroup':
        result = await encryptForGroup(...args);
        break;
      case 'decryptAndVerify':
        result = await decryptAndVerify(...args);
        break;
      case 'decryptGroupAndVerify':
        result = await decryptGroupAndVerify(...args);
        break;
      default:
        throw new Error('Método criptográfico desconhecido.');
    }
    self.postMessage({ id, success: true, result });
  } catch (error) {
    self.postMessage({ id, success: false, error: error?.message || String(error) });
  }
};
