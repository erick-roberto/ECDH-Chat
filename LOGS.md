# Logs do ECDH-Chat

O projeto tem dois registros de eventos que contam, passo a passo, o que acontece: a criação e a troca de chaves, o cofre local, a autenticação, as mensagens e os grupos.

| Onde | Como ver | Onde fica |
|---|---|---|
| **Servidor** | Terminal do `npm start` / `npm run dev` | Também em `backend/logs/chat-ecc.log` (uma linha JSON por evento) |
| **Navegador** | Botão **Logs** no canto inferior direito da tela (precisa ligar, veja abaixo) | Só na memória da aba (últimas 1000 linhas); some ao recarregar |

## Ligar e desligar os logs do navegador

Os logs do navegador vêm **desligados**: sem botão, sem registro e sem mensagens no console. Para ligar, coloque em `frontend/.env` (copie de `frontend/.env.example`):

```
VITE_ENABLE_LOGS=true
```

Depois reinicie o `npm run dev`, porque o Vite só lê o `.env` ao iniciar. Para desligar, apague a linha (ou use `false`) e reinicie.

| `VITE_ENABLE_LOGS` | `VITE_DEMO_SHOW_PRIVATE_KEYS` | Resultado |
|---|---|---|
| ausente | ausente | Logs desligados |
| `true` | ausente | Botão **Logs** e registro, sem chaves privadas |
| ausente | `true` | Logs ligados **com** chaves privadas (o modo demonstração liga os logs) |
| `true` | `true` | Igual à linha anterior |
| `false` | qualquer | Tudo desligado (o `false` vale mais que o modo demonstração) |

O `.gitignore` do frontend já ignora `.env` e `.env.*` (só o `.env.example` vai para o repositório), então essas variáveis não são commitadas. Os logs do servidor são independentes: seguem `LOG_LEVEL` e `LOG_FILE`.

## O que nunca aparece nos logs

- Chave privada (exceto no modo demonstração, abaixo), palavra-passe, palavra-passe do backup e chave do cofre. Campos com esses nomes viram `[REDACTADO]`, e o código nem os envia ao logger.
- Texto das mensagens, nem claro nem cifrado: só o tamanho (`[256 bytes cifrados]`).
- Chaves públicas, assinaturas e IVs longos aparecem encurtados (`02ab12cd…9f01ee (33 bytes)`). O **fingerprint** completo aparece, no mesmo formato da tela.

Os testes (`npm test` no backend e os testes do frontend) verificam essas garantias.

## Modo demonstração: mostrar a chave privada nos logs

Para apresentar o trabalho, dá para mostrar as chaves **privadas** no painel de logs do navegador. É desligado por padrão e precisa ser ligado de propósito:

1. Em `frontend/.env`, acrescente `VITE_DEMO_SHOW_PRIVATE_KEYS=true` (isso já liga os logs; `VITE_ENABLE_LOGS` não é necessário).
2. Reinicie o frontend (`npm run dev`). O Vite só lê o arquivo na inicialização.
3. Abra o painel **Logs**: aparece um aviso amarelo e a linha `demo_mode`.

O que passa a aparecer, e só no navegador:

| Evento | Campo |
|---|---|
| `key_generated` (criar conta) | `demoPrivateKey` |
| `key_in_memory` (ao entrar) | `demoPrivateKey` |
| `key_restored` (restaurar por backup ou chave) | `demoPrivateKey` |
| `rotation_new_key` (trocar a chave) | `demoOldPrivateKey` e `demoNewPrivateKey` |

Continuam sempre ocultos: palavras-passe (da conta e do backup), texto das mensagens e o servidor. O **servidor nunca recebe a chave privada**, então o log dele só mostra a pública e o fingerprint. Isso ajuda a demonstrar que a privada não sai do navegador: compare `key_generated` no painel com `key_registered` no terminal do servidor.

Cuidados:

- Use só contas de teste. Quem vir a chave privada assume a conta.
- Com o modo ligado, a chave também vai para o console do navegador (F12) e para os arquivos baixados do painel.
- Para voltar ao normal, apague a linha e reinicie o frontend.

## Configuração do servidor

Variáveis de ambiente (podem ficar no `.env`):

| Variável | Padrão | Efeito |
|---|---|---|
| `LOG_LEVEL` | `info` | `debug` mostra também o pacote recebido de cada evento (já sanitizado) e eventos de baixo nível; `warn` e `error` mostram menos |
| `LOG_FILE` | ligado | `false` não grava arquivo |
| `LOG_DIR` | `backend/logs` | Pasta do arquivo de log (gira em 5 MB: `chat-ecc.log.1`) |
| `LOG_COLOR` | automático | `false` desliga as cores do terminal |

Adicione `backend/logs/` ao `.gitignore`: o arquivo tem nomes de usuário e chaves públicas.

## Categorias

| Categoria | O que registra |
|---|---|
| `server` | Início, banco de dados, esquema, chaves e grupos carregados |
| `conn` | Conexões e desconexões |
| `auth` | Desafio, prova de posse da chave, sessão única |
| `key` | Ciclo de vida das chaves: criação, login, troca, consulta, backup |
| `req` | (servidor) Toda requisição recebida e o resultado |
| `msg` | Mensagens diretas, fila offline, histórico, apagar |
| `group` | Criação, convites, saída e mensagens de grupo |
| `vault` | (navegador) Cofre local: criar, abrir, regravar, remover |
| `trust` | (navegador) Contatos: chave fixada, verificada, alterada |
| `net` | (navegador) Eventos trocados com o servidor |

## Como a criação e a troca de chave aparecem

**Criar conta** (navegador, na ordem):

1. `key_generated`: par secp256k1 gerado no navegador (só a pública e o fingerprint aparecem).
2. `vault_created`: cofre local criado (PBKDF2-SHA256, 600 000 iterações, AES-256-GCM, chave não extraível).
3. `vault_loaded`: histórico e chaves fixadas decifrados.
4. `auth_start`, `challenge_received`: pedido e recebimento do desafio.
5. `auth_ok`: o servidor aceitou.

Servidor, para o mesmo fluxo: `challenge_issued`, `signature_ok` (prova de posse da chave), `key_registered` (chave pública gravada), `authenticated`.

**Os cálculos da chave** (navegador, categoria `key`, na ordem, ao criar conta, trocar a chave ou restaurar):

| Evento | O que mostra |
|---|---|
| `key_step_1_random` | O navegador sorteia 256 bits (`crypto.getRandomValues`): a chave privada *d*. Restaurando, é `key_step_1_given` (veio do backup) |
| `key_step_2_range` | *d* precisa estar entre 1 e *n*-1 (*n* = ordem da curva, `mathN`) |
| `key_step_3_curve` | Curva secp256k1, y² = x³ + 7 (mod *p*): `mathP`, `mathA`, `mathB` e o ponto gerador `mathGx`, `mathGy` |
| `key_step_4_multiply` | Chave pública Q = *d* × G (duplicar e somar): `mathQx`, `mathQy` |
| `key_step_5_oncurve` | Conferência de que Q está na curva (Qy² = Qx³ + 7 mod *p*) |
| `key_step_6_compress` | Formato comprimido: prefixo `02` (Qy par) ou `03` (ímpar) + Qx = 33 bytes (`mathCompressed`) |
| `key_step_7_fingerprint` | SHA-256 da chave pública comprimida (`mathSha256`); os 40 primeiros hex em grupos de 4 são o fingerprint |

Todos esses valores (curva, G, Q, hash) são **públicos** e aparecem inteiros, mesmo sem o modo demonstração. A chave privada e o custo da multiplicação (`demoBits`, `demoDoublings`, `demoAdditions`: quantas duplicações e somas o cálculo faz, que dependem de *d*) só aparecem no modo demonstração. Os cálculos foram conferidos nos testes contra vetores conhecidos da secp256k1 (1·G e 2·G).

**Entrar:** `vault_unlocked` (ou `vault_unlock_failed` se a palavra-passe estiver errada), depois o desafio, e no servidor `key_login`.

**Trocar a chave:**

1. Navegador: `vault_unlocked` (reconfirma a palavra-passe), `rotation_new_key` (fingerprint antigo e novo).
2. Servidor: `rotation_verified` (a chave antiga assinou a nova), `key_rotated` (troca atômica no banco), `session_replaced`, `pending_discarded`.
3. Navegador: `rotation_accepted`, `vault_rewritten`.

**Backup:** `backup_exported` e, ao restaurar, `backup_imported` ou `backup_import_failed`.

## Mensagens

Envio direto (navegador): `peer_key_checked` (chave do contato conferida), `message_encrypted` (ECDH efêmero, HKDF, AES-256-GCM, assinatura), `message_sent`. Servidor: `direct_validated` e `direct_delivered` ou `direct_queued`. Quem recebe: `message_decrypted` ou `message_rejected` (com o motivo).

Grupos: `group_create`, `group_created`, `invite_accepted`, `group_left`, `group_message_encrypted`, `group_message` (servidor), `group_message_decrypted`.

Apagar: `delete_conversation`, `conversation_deleted`, `delete_all_history`, `history_wiped`.

## Exemplo (servidor, `LOG_LEVEL=info`)

```
20:57:11.862 INFO  auth   challenge_issued   Desafio aleatório de 32 bytes emitido (uso único) nonce=a6553729…8eae5b (32 bytes) ttlMs=60000
20:57:11.863 INFO  auth   signature_ok       Prova de posse da chave privada verificada … userID=alice intent=create fingerprint=e707 c099 d388 …
20:57:11.864 INFO  key    key_registered     Conta nova: a chave pública de alice foi gravada (a privada nunca chega ao servidor)
20:57:11.865 INFO  msg    direct_validated   Pacote direto válido: estrutura, carimbo de tempo (±5 min) e assinatura ECDSA conferem from=alice to=bob ciphertextBytes=256
20:57:11.866 WARN  req    register_public_key recusado … out={"success":false,"code":"KEY_MISMATCH", …}
20:57:11.866 INFO  key    key_rotated        Chave pública de alice substituída no banco … oldFingerprint=e707 … newFingerprint=5929 …
```

## Painel do navegador

- Chips por categoria para esconder ou mostrar, nível mínimo e busca (usuário, evento, fingerprint).
- Clique em uma linha para ver todos os campos em JSON.
- **Copiar**, **Baixar .txt** e **Baixar .jsonl** exportam o que está filtrado; **Limpar** esvazia.
