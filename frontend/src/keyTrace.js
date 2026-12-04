import { explainKeyDerivation, scalarCost } from './crypto';
import { log, demoSecret, isDemoMode, isLogsEnabled } from './logger';

// Registra, passo a passo, como a chave pública nasce da chave privada
// (secp256k1). Os valores da curva e da chave pública são públicos e aparecem
// inteiros. A chave privada e o custo da multiplicação (que dependem dela) só
// aparecem no modo demonstração.
//
// origin: 'random' (chave nova, sorteada aqui) ou 'restored' (veio de backup/entrada).
export function logKeyDerivation(userID, privateKey, origin = 'random') {
  if (!isLogsEnabled()) return; // logs desligados: nem calcula o passo a passo
  try {
    const t = explainKeyDerivation(privateKey);
    const cost = isDemoMode() ? scalarCost(privateKey) : undefined; // depende da privada: só no modo demonstração

    if (origin === 'random') {
      log.info('key', 'key_step_1_random', 'Passo 1: o navegador sorteia 256 bits com o gerador seguro do sistema (crypto.getRandomValues). Esse número é a chave privada d', {
        userID, bits: 256, demoPrivateKey: demoSecret(privateKey),
      });
    } else {
      log.info('key', 'key_step_1_given', 'Passo 1: a chave privada d veio do backup ou foi informada (não foi sorteada agora)', {
        userID, demoPrivateKey: demoSecret(privateKey),
      });
    }
    log.info('key', 'key_step_2_range', 'Passo 2: d precisa estar entre 1 e n-1, onde n é a ordem da curva (se não estiver, sorteia de novo). Esta passou', {
      userID, mathN: t.n, valid: true,
    });
    log.info('key', 'key_step_3_curve', 'Passo 3: a curva é secp256k1: y² = x³ + 7 (mod p). G é o ponto gerador, igual para todo mundo', {
      curve: t.curve, mathP: t.p, mathA: t.a, mathB: t.b, mathGx: t.Gx, mathGy: t.Gy,
    });
    log.info('key', 'key_step_4_multiply', 'Passo 4: a chave pública é o ponto Q = d × G (G somado a si mesmo d vezes, calculado por "duplicar e somar"). Voltar de Q para d é o problema do logaritmo discreto, considerado inviável', {
      userID, mathQx: t.Qx, mathQy: t.Qy,
      demoBits: cost?.bits, demoDoublings: cost?.doublings, demoAdditions: cost?.additions,
    });
    log.info('key', 'key_step_5_oncurve', 'Passo 5: conferência: o ponto Q realmente está na curva (Qy² = Qx³ + 7 mod p)', {
      userID, onCurve: t.onCurve,
    });
    log.info('key', 'key_step_6_compress', 'Passo 6: formato comprimido (33 bytes): prefixo 02 se Qy é par ou 03 se é ímpar, seguido de Qx. Qy é recuperável a partir de Qx', {
      userID, yParity: t.yParity, prefix: t.prefix, mathCompressed: t.compressed,
    });
    log.info('key', 'key_step_7_fingerprint', 'Passo 7: o fingerprint é o SHA-256 da chave pública comprimida; os 40 primeiros caracteres hexadecimais, em grupos de 4', {
      userID, mathSha256: t.sha256, fingerprint: t.fingerprint,
    });
  } catch (error) {
    log.error('key', 'key_trace_failed', 'Não foi possível detalhar o cálculo da chave', { error });
  }
}
