import { useEffect, useMemo, useRef, useState } from 'react';
import {
  createIdentity, publicFromPrivate, validatePrivateKey, signRegistration,
  newGroupID, signGroupGrant, verifyGroupGrant, fingerprint, signKeyRotation,
} from './crypto';
import { runCrypto } from './workerClient';
import { validatePassword, MIN_PASSWORD_LENGTH } from './vault';
import {
  listAccounts, accountExists, hasLegacyVault, createAccount, unlockAccount, removeAccount,
  changePassword, saveMessages, loadMessages, loadTrust, saveTrust, migrateLegacyAccount,
  exportBackup, importBackup, validateUserID, normalizeUserID,
} from './accounts';
import Login from './Login';
import LogPanel from './LogPanel';
import { log, demoSecret, isDemoMode } from './logger';
import { logKeyDerivation } from './keyTrace';
import { createSocket, emitAck } from './socket';
import {
  checkKey, pinKey, acceptNewKey, markVerified, getPin, getVerifiedMap, alreadySeen,
  attachKeyring, detachKeyring,
} from './keyring';

// Inatividade máxima antes de fechar a sessão (a chave sai da memória).
const IDLE_LOCK_MS = 15 * 60 * 1000;

function downloadText(filename, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// Estado de um membro dentro de um grupo ('accepted' | 'invited' | 'left').
// Grupos antigos, sem esse campo, contam como aceitos.
const statusIn = (group, userID) => group?.memberStatus?.[userID] ?? 'accepted';
const countAccepted = group => (group?.members || []).filter(id => statusIn(group, id) === 'accepted').length;

function formatTime(timestamp) {
  if (!timestamp) return '';
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return '';
  const today = new Date();
  const isToday = date.toDateString() === today.toDateString();
  if (isToday) return date.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
  return date.toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' });
}

function getLastMessage(messages, userID) {
  for (let i = messages.length - 1; i >= 0; i--) {
    if (messages[i].peer === userID) return messages[i];
  }
  return null;
}

export default function App() {
  const socket = useMemo(() => createSocket(), []);

  const [accounts, setAccounts] = useState(listAccounts);
  const [ready, setReady] = useState(false);

  const [identity, setIdentity] = useState(null);
  const [userID, setUserID] = useState('');
  const [status, setStatus] = useState('Desconectado');
  const [users, setUsers] = useState([]);
  const [target, setTarget] = useState('');
  const [draft, setDraft] = useState('');
  const [messages, setMessages] = useState([]);
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [backupPasswordInput, setBackupPasswordInput] = useState('');
  const [wipeOnRotate, setWipeOnRotate] = useState(false);
  const [groupMembers, setGroupMembers] = useState('');
  const [conversationSearch, setConversationSearch] = useState('');
  const [groups, setGroups] = useState([]);
  const [activeGroupID, setActiveGroupID] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [trustVersion, setTrustVersion] = useState(0);

  const identityRef = useRef(identity);
  const userRef = useRef(userID);
  const sessionRef = useRef(null);
  const readyRef = useRef(false);
  const lastActivityRef = useRef(Date.now());
  const groupsRef = useRef(groups);

  useEffect(() => { identityRef.current = identity; }, [identity]);
  useEffect(() => { userRef.current = userID; }, [userID]);
  useEffect(() => { readyRef.current = ready; }, [ready]);
  useEffect(() => { groupsRef.current = groups; }, [groups]);

  function rememberMessage(message) {
    const currentUserID = identityRef.current?.userID;

    setMessages(previous => {
      const key = item => `${item.type || 'direct'}:${item.groupID || ''}:${item.id}`;
      let updated;
      
      if (previous.some(item => key(item) === key(message))) {
        updated = previous.map(item => key(item) === key(message) ? { ...item, ...message } : item);
      } else {
        updated = [...previous, message];
      }

      if (currentUserID && sessionRef.current) {
        saveMessages(sessionRef.current, updated);
      }
      return updated;
    });
  }

  const targetRef = useRef(target);
  const verifiedMap = useMemo(() => getVerifiedMap(), [trustVersion]);
  const targetPin = useMemo(() => (target ? getPin(target) : null), [target, trustVersion]);
  const messageListRef = useRef(null);
  useEffect(() => { targetRef.current = target; }, [target]);

  const conversations = useMemo(() => {
    const directMessages = messages.filter(message => !message.groupID && message.type !== 'group');
    const contactIDs = new Set();
    directMessages.forEach(message => { if (message.peer) contactIDs.add(message.peer); });
    contactIDs.delete(identity?.userID || userID);

    return Array.from(contactIDs)
      .map(id => {
        const lastMessage = getLastMessage(directMessages, id);
        return {
          id,
          lastMessage,
          lastTimestamp: lastMessage?.timestamp || 0,
          online: users.includes(id),
        };
      })
      .sort((a, b) => {
        if (a.lastTimestamp !== b.lastTimestamp) return b.lastTimestamp - a.lastTimestamp;
        if (a.online !== b.online) return Number(b.online) - Number(a.online);
        return a.id.localeCompare(b.id);
      });
  }, [users, messages, identity, userID]);

  const filteredConversations = useMemo(() => {
    const query = conversationSearch.trim().toLocaleLowerCase('pt-BR');
    if (!query) return conversations;
    return conversations.filter(conv => conv.id.toLocaleLowerCase('pt-BR').includes(query));
  }, [conversations, conversationSearch]);

  const activeMessages = useMemo(() => {
    const filteredMessages = activeGroupID
      ? messages.filter(message => message.groupID === activeGroupID)
      : messages.filter(message => !message.groupID && message.peer === target);

    return [...filteredMessages].sort((a, b) => (Number(a.timestamp) || 0) - (Number(b.timestamp) || 0));
  }, [messages, target, activeGroupID]);

  useEffect(() => {
    const element = messageListRef.current;
    if (element) element.scrollTop = element.scrollHeight;
  }, [activeMessages, target]);

  useEffect(() => {
    if (isDemoMode()) {
      log.warn('ui', 'demo_mode', 'MODO DEMONSTRAÇÃO: as chaves privadas aparecem nos logs. Use só com contas de teste; palavras-passe e mensagens continuam ocultas');
    }
    let hadConnection = false;

    socket.on('connect', async () => {
      setStatus('Conectado');
      log.info('net', 'connected', 'Conexão com o servidor estabelecida (WebSocket/Socket.IO)', { socketId: socket.id });
      const reconnected = hadConnection;
      hadConnection = true;
      if (!reconnected) return;

      const me = identityRef.current;
      if (!me || !sessionRef.current || !readyRef.current) return;

      try {
        log.info('auth', 'auto_reauth', 'Conexão recuperada: autenticando de novo com a mesma chave', { userID: me.userID });
        await authenticate(me.userID, me);
      } catch (error) {
        log.error('auth', 'auto_reauth_failed', 'Reautenticação automática falhou', { error });
        setNotice(`Reconexão automática falhou: ${error.message}`);
      }
    });
    socket.on('disconnect', reason => {
      setStatus('Desconectado');
      log.warn('net', 'disconnected', 'Conexão com o servidor encerrada', { reason });
    });
    socket.on('connect_error', err => {
      log.error('net', 'connect_error', 'Falha ao conectar ao servidor', { error: err });
      setNotice(`Falha de conexão: ${err.message}`);
    });
    socket.on('user_list_update', list => {
      log.debug('net', 'presence', 'Lista de usuários online atualizada', { online: Array.isArray(list) ? list.length : 0 });
      setUsers(Array.isArray(list) ? list.filter(id => id !== userRef.current) : []);
    });
    socket.on('session_replaced', () => {
      log.warn('auth', 'session_replaced', 'O servidor encerrou esta sessão: a conta entrou em outro lugar');
      logout('Sua conta entrou em outra sessão. Esta sessão foi encerrada.');
    });
    socket.on('conversation_deleted', ({ peerID } = {}) => {
      if (typeof peerID !== 'string') return;
      log.info('msg', 'peer_deleted_conversation', `${peerID} apagou a conversa; a cópia local também será apagada`, { peerID });
      purgeLocalMessages(message => !message.groupID && message.peer === peerID);
      setNotice(`${peerID} apagou a conversa com você. A cópia local também foi apagada.`);
    });
    socket.on('receive_encrypted_message', packet => handleIncoming(packet));
    socket.on('receive_group_encrypted_message', packet => handleIncomingGroup(packet));
    socket.on('your_groups', groupList => {
      const accepted = [];
      for (const group of Array.isArray(groupList) ? groupList : []) {
        if (admitGroup(group)) accepted.push(group);
      }
      setGroups(accepted);
    });
    socket.on('group_created', groupData => applyGroupUpdate(groupData));
    socket.on('group_updated', groupData => applyGroupUpdate(groupData));
    socket.on('pending_messages', async (packets, ack) => {
      log.info('msg', 'pending_received', 'Mensagens que ficaram na fila offline chegaram; vão ser decifradas e verificadas uma a uma', { count: Array.isArray(packets) ? packets.length : 0 });
      try {
        await Promise.all(
          (packets || []).map(packet =>
            packet.type === 'group' ? handleIncomingGroup(packet, true) : handleIncoming(packet, true)
          )
        );
        if (typeof ack === 'function') ack({ success: true });
      } catch (error) {
        if (typeof ack === 'function') ack({ success: false });
      }
    });

    return () => {
      socket.removeAllListeners();
      socket.disconnect();
    };
  }, []);

  // Bloqueio por inatividade: fecha a sessão e apaga a chave da memória.
  useEffect(() => {
    if (!ready) return undefined;
    const touch = () => { lastActivityRef.current = Date.now(); };
    const events = ['pointerdown', 'keydown', 'touchstart', 'wheel'];
    events.forEach(name => window.addEventListener(name, touch, { passive: true }));
    const timer = setInterval(() => {
      if (Date.now() - lastActivityRef.current > IDLE_LOCK_MS) {
        logout('Sessão encerrada por inatividade. Entre novamente.');
      }
    }, 15000);
    return () => {
      events.forEach(name => window.removeEventListener(name, touch));
      clearInterval(timer);
    };
  }, [ready]);

  async function ensureConnected() {
    if (socket.connected) return;
    await new Promise((resolve, reject) => {
      const onConnect = () => { cleanup(); resolve(); };
      const onError = err => { cleanup(); reject(new Error(`Servidor indisponível: ${err.message}`)); };
      const cleanup = () => { socket.off('connect', onConnect); socket.off('connect_error', onError); };
      socket.once('connect', onConnect);
      socket.once('connect_error', onError);
      socket.connect();
    });
  }

  // intent 'create': nome novo (falha se já existe). 'login': conta existente.
  async function authenticate(id, ident, { create = false } = {}) {
    log.info('auth', 'auth_start', create ? 'Criando a conta no servidor: pedindo desafio' : 'Entrando no servidor: pedindo desafio', { userID: id, intent: create ? 'create' : 'login' });
    const challenge = await emitAck(socket, 'get_auth_challenge', {});
    if (!challenge.success || !challenge.nonce || !challenge.audience) {
      throw new Error('Não foi possível obter o desafio de autenticação.');
    }
    log.info('auth', 'challenge_received', 'Desafio recebido; vou assiná-lo com a chave privada (ECDSA). Ela não sai deste navegador', {
      nonce: challenge.nonce, audience: challenge.audience, publicKey: ident.publicKey, fingerprint: fingerprint(ident.publicKey),
    });

    const response = await emitAck(socket, 'register_public_key', {
      userID: id,
      publicKey: ident.publicKey,
      signature: signRegistration(ident.privateKey, id, challenge.nonce, challenge.audience, create ? 'create' : 'login'),
      create,
    });

    if (!response.success) {
      log.warn('auth', 'auth_refused', 'O servidor recusou a autenticação', { code: response.code, reason: response.message });
      const error = new Error(response.message || 'Autenticação recusada.');
      error.code = response.code;
      throw error;
    }
    log.info('auth', 'auth_ok', create ? 'Conta criada no servidor e autenticada' : 'Autenticado no servidor', { userID: id });
    return id;
  }

  function resetSessionState() {
    detachKeyring();
    sessionRef.current = null;
    identityRef.current = null;
    userRef.current = '';
    readyRef.current = false;
    setReady(false);
    setIdentity(null);
    setUserID('');
    setMessages([]);
    setGroups([]);
    setUsers([]);
    setTarget('');
    targetRef.current = '';
    setActiveGroupID('');
    setDraft('');
    setCurrentPassword('');
    setNewPassword('');
    setBackupPasswordInput('');
    setWipeOnRotate(false);
  }

  function logout(reason) {
    log.info('auth', 'logout', 'Sessão encerrada: chave privada, chave do cofre e histórico removidos da memória; conexão fechada', { reason: reason || 'usuário saiu' });
    try { socket.disconnect(); } catch { /* já desconectado */ }
    resetSessionState();
    setAccounts(listAccounts());
    setStatus('Desconectado');
    setNotice(reason || 'Você saiu. A chave foi removida da memória.');
  }

  // Abre a conta: carrega o histórico e o chaveiro cifrados, autentica no servidor
  // e só então mostra o chat. Se a autenticação falhar, nada fica na memória.
  async function enterAccount(session, ident, { create = false } = {}) {
    const [history, trust] = await Promise.all([loadMessages(session), loadTrust(session)]);
    log.info('vault', 'vault_loaded', 'Histórico e chaves fixadas decifrados do cofre local', {
      userID: ident.userID, messages: history.length, pinnedContacts: Object.keys(trust.pins || {}).length,
    });

    // Estado preparado ANTES de autenticar: grupos e mensagens pendentes chegam
    // logo depois do registro e precisam encontrar a identidade carregada.
    sessionRef.current = session;
    identityRef.current = ident;
    userRef.current = ident.userID;
    log.info('key', 'key_in_memory', 'Chave privada decifrada do cofre e mantida só na memória desta aba (nunca vai ao servidor); some ao sair ou após 15 min parado', {
      userID: ident.userID, publicKey: ident.publicKey, fingerprint: fingerprint(ident.publicKey),
      demoPrivateKey: demoSecret(ident.privateKey),
    });
    attachKeyring(trust, data => { if (sessionRef.current) saveTrust(sessionRef.current, data); });
    setIdentity(ident);
    setUserID(ident.userID);
    setMessages(history);
    setTrustVersion(v => v + 1);

    try {
      await ensureConnected();
      await authenticate(ident.userID, ident, { create });
    } catch (error) {
      resetSessionState();
      throw error;
    }

    lastActivityRef.current = Date.now();
    readyRef.current = true;
    setReady(true);
    setAccounts(listAccounts());
  }

  async function handleLogin({ userID: id, password }) {
    setBusy(true);
    try {
      const idError = validateUserID(id);
      if (idError) throw new Error(idError);

      let opened;
      if (accountExists(id)) opened = await unlockAccount(id, password);
      else if (hasLegacyVault()) {
        const migrated = await migrateLegacyAccount(id, password);
        opened = migrated;
      } else throw new Error('Conta não encontrada neste navegador. Use "Criar conta" ou restaure por backup ou chave privada.');

      try {
        await enterAccount(opened.session, opened.identity);
      } catch (error) {
        // Conta local existe, mas o servidor não a conhece (ex.: banco reiniciado).
        if (error.code !== 'UNKNOWN_USER') throw error;
        log.warn('auth', 'unknown_on_server', 'A conta existe aqui, mas não no servidor (banco reiniciado?)', { userID: id });
        const again = window.confirm(
          `A conta "${id}" não existe neste servidor (o banco pode ter sido reiniciado).\n\nRegistrar esta identidade local no servidor agora? Suas conversas antigas no servidor não voltam.`
        );
        if (!again) throw error;
        await enterAccount(opened.session, opened.identity, { create: true });
      }
      setNotice(`Bem-vindo, ${id}.`);
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  // Criação: primeiro o cofre local (a chave nunca fica só na memória) e depois o
  // servidor. Se o servidor recusar (ex.: nome em uso), o cofre recém-criado é apagado.
  async function createAndEnter(ident, password) {
    const session = await createAccount(ident.userID, password, ident);
    try {
      await enterAccount(session, ident, { create: true });
    } catch (error) {
      removeAccount(ident.userID);
      setAccounts(listAccounts());
      throw error;
    }
  }

  async function handleCreate({ userID: id, password }) {
    setBusy(true);
    try {
      const idError = validateUserID(id);
      if (idError) throw new Error(idError);
      const passwordError = validatePassword(password);
      if (passwordError) throw new Error(passwordError);
      if (accountExists(id)) throw new Error('Já existe uma conta com este nome neste navegador. Use "Entrar".');

      await ensureConnected(); // confere o servidor antes de gerar qualquer chave
      const created = createIdentity();
      logKeyDerivation(id, created.privateKey, 'random');
      log.info('key', 'key_generated', 'Par de chaves secp256k1 gerado neste navegador: escalar aleatório de 256 bits (CSPRNG) × ponto gerador G', {
        userID: id, curve: 'secp256k1', publicKey: created.publicKey, fingerprint: fingerprint(created.publicKey),
        demoPrivateKey: demoSecret(created.privateKey),
      });
      await createAndEnter({ ...created, userID: id }, password);
      setNotice(`Conta "${id}" criada. Faça um backup da sua chave (menu da conta).`);
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  // Conta que já existe no servidor mas não neste navegador: restaura a chave e
  // entra (create=false: o servidor confere que a chave é a da conta).
  async function restoreAndEnter(ident, localPassword) {
    const idError = validateUserID(ident.userID);
    if (idError) throw new Error(idError);
    const passwordError = validatePassword(localPassword);
    if (passwordError) throw new Error(passwordError);
    if (accountExists(ident.userID)) throw new Error('Esta conta já existe neste navegador. Use "Entrar".');

    validatePrivateKey(ident.privateKey);
    const identity = { userID: ident.userID, privateKey: ident.privateKey, publicKey: publicFromPrivate(ident.privateKey) };
    logKeyDerivation(identity.userID, identity.privateKey, 'restored');
    log.info('key', 'key_restored', 'Chave privada restaurada; a pública foi recalculada a partir dela (ponto G × privada)', {
      userID: identity.userID, publicKey: identity.publicKey, fingerprint: fingerprint(identity.publicKey),
      demoPrivateKey: demoSecret(identity.privateKey),
    });

    await ensureConnected();
    const session = await createAccount(identity.userID, localPassword, identity);
    try {
      await enterAccount(session, identity, { create: false });
    } catch (error) {
      removeAccount(identity.userID);
      setAccounts(listAccounts());
      throw error;
    }
  }

  async function handleRestoreBackup({ text, backupPassword, localPassword }) {
    setBusy(true);
    try {
      const ident = await importBackup(text, backupPassword);
      await restoreAndEnter(ident, localPassword);
      setNotice(`Conta "${ident.userID}" restaurada neste navegador.`);
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRestoreKey({ userID: id, privateKey, localPassword }) {
    setBusy(true);
    try {
      await restoreAndEnter({ userID: id, privateKey: privateKey.trim().toLowerCase() }, localPassword);
      setNotice(`Conta "${id}" restaurada neste navegador.`);
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  // Remove mensagens do histórico local (e regrava o cofre cifrado).
  function purgeLocalMessages(predicate) {
    setMessages(previous => {
      const updated = previous.filter(message => !predicate(message));
      if (sessionRef.current) saveMessages(sessionRef.current, updated);
      return updated;
    });
  }

  // Apaga a conversa no servidor E na tela do outro usuário (se estiver online).
  async function deleteConversation(peerID) {
    const ok = window.confirm(
      `Apagar a conversa com "${peerID}" para os DOIS lados?\n\nSai do servidor, do seu histórico e do histórico de ${peerID} (se ele estiver online agora; se estiver offline, a cópia dele no navegador permanece). Não dá para desfazer.`
    );
    if (!ok) return;
    setBusy(true);
    try {
      log.info('msg', 'delete_conversation', `Pedindo ao servidor para apagar a conversa com ${peerID} para os dois lados`, { peerID });
      const response = await emitAck(socket, 'delete_conversation', { peerID });
      if (!response.success) throw new Error(response.message || 'Não foi possível apagar a conversa.');
      log.info('msg', 'conversation_deleted', 'Conversa apagada no servidor; apagando a cópia local', { peerID, deleted: response.deleted });
      purgeLocalMessages(message => !message.groupID && message.peer === peerID);
      setNotice(`Conversa com ${peerID} apagada.`);
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function wipeAllHistory() {
    log.info('msg', 'delete_all_history', 'Pedindo ao servidor para apagar todo o meu histórico');
    const response = await emitAck(socket, 'delete_all_history', {});
    if (!response.success) throw new Error(response.message || 'Não foi possível apagar o histórico.');
    log.info('msg', 'history_wiped', 'Histórico apagado no servidor; apagando a cópia local', { deleted: response.deleted, peers: response.peers });
    purgeLocalMessages(() => true);
    return response;
  }

  async function deleteAllHistory() {
    const ok = window.confirm(
      'Apagar TODO o seu histórico de mensagens?\n\nAs conversas somem do servidor, do seu navegador e da tela dos contatos que estiverem online agora (contatos offline mantêm a cópia local deles). Não dá para desfazer.'
    );
    if (!ok) return;
    setBusy(true);
    try {
      await wipeAllHistory();
      setNotice('Todo o histórico foi apagado.');
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function reconnect() {
    setBusy(true);
    try {
      const me = identityRef.current;
      if (!me) throw new Error('Entre numa conta primeiro.');
      await ensureConnected();
      await authenticate(me.userID, me);
      setNotice('Sessão reautenticada.');
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function backupIdentity() {
    setBusy(true);
    try {
      const me = identityRef.current;
      if (!me) throw new Error('Entre numa conta primeiro.');
      const passwordError = validatePassword(backupPasswordInput);
      if (passwordError) throw new Error(passwordError);
      const file = await exportBackup(me, backupPasswordInput);
      log.info('key', 'backup_exported', 'Backup gerado: identidade cifrada com AES-256-GCM, chave derivada da palavra-passe do backup (PBKDF2). A palavra-passe não é guardada em lugar nenhum', {
        userID: me.userID, fileBytes: file.length,
      });
      downloadText(`chat-backup-${me.userID}.json`, file);
      setBackupPasswordInput('');
      setNotice('Backup salvo. Guarde o arquivo e a palavra-passe dele em lugares separados.');
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function rotateIdentity() {
    setBusy(true);
    try {
      if (!currentPassword) throw new Error('Introduza a palavra-passe atual da conta.');
      const newPasswordError = validatePassword(newPassword);
      if (newPasswordError) throw new Error(newPasswordError);

      const activeUserID = identityRef.current?.userID;
      if (!activeUserID) throw new Error('Entre numa conta primeiro.');

      // Reconfirma a palavra-passe: a troca de chave é uma ação sensível.
      const { identity: previous } = await unlockAccount(activeUserID, currentPassword);

      await ensureConnected();

      const challenge = await emitAck(socket, 'get_auth_challenge', {});
      if (!challenge.success || !challenge.nonce || !challenge.audience) throw new Error('Não foi possível obter o desafio de autenticação.');

      const next = createIdentity();
      logKeyDerivation(previous.userID, next.privateKey, 'random');
      log.info('key', 'rotation_new_key', 'Troca de chave: novo par gerado; a chave ANTIGA vai assinar a nova para provar que quem pede é o dono', {
        userID: previous.userID, oldFingerprint: fingerprint(previous.publicKey), newFingerprint: fingerprint(next.publicKey),
        oldPublicKey: previous.publicKey, newPublicKey: next.publicKey,
        demoOldPrivateKey: demoSecret(previous.privateKey), demoNewPrivateKey: demoSecret(next.privateKey),
      });
      const response = await emitAck(socket, 'register_public_key', {
        userID: previous.userID,
        publicKey: next.publicKey,
        signature: signRegistration(next.privateKey, previous.userID, challenge.nonce, challenge.audience, 'login'),
        create: false,
        previousPublicKey: previous.publicKey,
        rotationSignature: signKeyRotation(
          previous.privateKey, previous.userID, previous.publicKey, next.publicKey, challenge.nonce
        ),
      });

      if (!response.success) {
        log.warn('key', 'rotation_refused', 'O servidor recusou a troca de chave', { code: response.code, reason: response.message });
        throw new Error(response.message || 'Troca de chave recusada.');
      }
      log.info('key', 'rotation_accepted', 'Servidor aceitou a nova chave (verificou a assinatura da chave antiga e trocou no banco); mensagens pendentes da chave antiga foram descartadas', { userID: previous.userID });

      const updated = { ...next, userID: previous.userID };
      const nextSession = await changePassword(sessionRef.current, updated, newPassword);
      log.info('vault', 'vault_rewritten', 'Cofre regravado com a chave nova, nova palavra-passe, novo sal e novo IV; histórico e chaves fixadas recifrados', { userID: previous.userID });

      sessionRef.current = nextSession;
      setIdentity(updated);
      identityRef.current = updated;
      setCurrentPassword('');
      setNewPassword('');
      let message = 'Chave rotacionada. A chave antiga assinou a nova e o cofre foi atualizado.';
      if (wipeOnRotate) {
        try {
          await wipeAllHistory();
          message += ' O histórico foi apagado.';
        } catch (error) {
          message += ` Mas não foi possível apagar o histórico: ${error.message}`;
        }
        setWipeOnRotate(false);
      }
      setNotice(message);
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  // interactive=true: ação do próprio usuário (ex.: enviar a um contato novo) -> a
  // chave nova exige confirmação explícita do fingerprint. Em recebimento
  // automático a chave é fixada como NÃO verificada (e a UI sinaliza isso).
  async function getPeerKey(peerID, { interactive = false } = {}) {
    const res = await emitAck(socket, 'request_public_key', { targetUserID: peerID });
    if (!res.success) throw new Error(res.message || 'Não foi possível obter a chave pública do usuário.');

    const state = checkKey(peerID, res.publicKey);
    log.info('trust', 'peer_key_checked', `Chave pública de ${peerID} obtida do servidor e comparada com a fixada neste navegador (TOFU)`, {
      peerID, status: state.status, verified: Boolean(state.verified), publicKey: res.publicKey, fingerprint: fingerprint(res.publicKey),
    });

    if (state.status === 'new') {
      if (interactive) {
        const accept = window.confirm(
          `Primeiro contato com "${peerID}".\n\nFingerprint da chave recebida do servidor:\n${fingerprint(res.publicKey)}\n\nQuem distribui as chaves é o servidor. Para ter certeza de que esta chave é mesmo de "${peerID}", compare este fingerprint com ele por outro canal (pessoalmente ou por ligação) antes de aceitar.\n\nAceitar esta chave?`
        );
        if (!accept) throw new Error(`A chave de ${peerID} não foi aceita.`);
        pinKey(peerID, res.publicKey);
        setNotice(`Chave de "${peerID}" aceita, mas ainda NÃO verificada. Compare o fingerprint e use "Marcar como verificado".`);
      } else {
        pinKey(peerID, res.publicKey);
        setNotice(`Contato novo "${peerID}": chave NÃO verificada. Confirme o fingerprint com ele.`);
      }
      setTrustVersion(v => v + 1);
    } else if (state.status === 'changed') {
      const accept = window.confirm(
        `ATENÇÃO: A chave pública de "${peerID}" mudou!${state.verified ? '\n\nEsta chave estava VERIFICADA.' : ''}\n\nPode ser um ataque ou o utilizador reinstalou a aplicação.\n\nNovo Fingerprint: ${fingerprint(res.publicKey)}\n\nAceitar nova chave? (ela voltará a ficar não verificada)`
      );
      if (accept) {
        acceptNewKey(peerID, res.publicKey);
        setTrustVersion(v => v + 1);
      } else {
        throw new Error(`A chave pública de ${peerID} mudou e a alteração foi rejeitada.`);
      }
    }
    return res.publicKey;
  }

  function verifyContact(peerID) {
    const pin = getPin(peerID);
    if (!pin) return;
    const ok = window.confirm(
      `Marcar "${peerID}" como verificado?\n\nFingerprint: ${fingerprint(pin.key)}\n\nSó confirme se você comparou este fingerprint com ${peerID} por outro canal (pessoalmente, ligação...) e ele é idêntico.`
    );
    if (!ok) return;
    markVerified(peerID, pin.key);
    log.info('trust', 'peer_verified', `${peerID} marcado como verificado: o fingerprint foi conferido por outro canal`, { peerID, fingerprint: fingerprint(pin.key) });
    setTrustVersion(v => v + 1);
    setNotice(`"${peerID}" marcado como verificado.`);
  }

  function isGroupShapeValid(group) {
    const keys = group?.groupKeys;
    if (!group || !Array.isArray(keys) || !Array.isArray(group.members)) return false;
    const names = keys.map(item => item.username).sort().join('|');
    return names === [...group.members].sort().join('|');
  }

  function myGroupStatus(group) {
    return statusIn(group, identityRef.current?.userID || userRef.current);
  }

  // Valida um grupo recebido do servidor. Convite pendente só passa pela
  // validação estrutural: nenhuma chave é fixada até o usuário aceitar.
  function admitGroup(group) {
    const status = myGroupStatus(group);
    if (status === 'left') return false;
    if (status === 'invited') return isGroupShapeValid(group);
    return acceptGroup(group);
  }

  function applyGroupUpdate(groupData) {
    if (!groupData || typeof groupData.groupID !== 'string') return;
    if (myGroupStatus(groupData) === 'left') {
      setGroups(prev => prev.filter(g => g.groupID !== groupData.groupID));
      return;
    }
    if (!admitGroup(groupData)) return;
    setGroups(prev => [...prev.filter(g => g.groupID !== groupData.groupID), groupData]);
  }

  function acceptGroup(group, { interactive = false } = {}) {
    try {
      if (!isGroupShapeValid(group)) return false;
      const keys = group.groupKeys;
      const myID = identityRef.current?.userID || userRef.current;

      // Ao aceitar um convite, o usuário confere os fingerprints dos membros novos.
      const unseen = keys.filter(item => item.username !== myID && checkKey(item.username, item.publicKey).status === 'new');
      if (interactive && unseen.length > 0) {
        const list = unseen.map(item => `• ${item.username}: ${fingerprint(item.publicKey)}`).join('\n');
        const ok = window.confirm(
          `Este grupo inclui contatos que você ainda não conhece. Confira os fingerprints (idealmente por outro canal):\n\n${list}\n\nAceitar estas chaves?`
        );
        if (!ok) {
          setNotice('Grupo recusado: chaves de contatos novos não confirmadas.');
          return false;
        }
      }

      for (const item of keys) {
        const state = checkKey(item.username, item.publicKey);
        if (state.status === 'new') {
          pinKey(item.username, item.publicKey);
          continue;
        }
        if (state.status === 'changed') {
          if (item.username === myID) {
            acceptNewKey(item.username, item.publicKey);
            continue;
          }
          const accept = window.confirm(
            `A chave pública de "${item.username}" mudou.${state.verified ? '\n\nEsta chave estava VERIFICADA.' : ''}\n\nNovo Fingerprint: ${fingerprint(item.publicKey)}\n\nAceitar a nova chave no grupo?`
          );
          if (!accept) {
            setNotice(`Grupo recusado: a chave pública de ${item.username} mudou.`);
            return false;
          }
          acceptNewKey(item.username, item.publicKey);
        }
      }
      setTrustVersion(v => v + 1);

      const creatorKey = keys.find(item => item.username === group.createdBy)?.publicKey;
      if (!creatorKey || !verifyGroupGrant(group, creatorKey)) {
        setNotice('Grupo recusado: assinatura do criador inválida.');
        return false;
      }
      return true;
    } catch (error) {
      setNotice(`Grupo recusado: ${error.message}`);
      return false;
    }
  }

  async function acceptInvite(group) {
    setBusy(true);
    try {
      // Valida a assinatura do criador e fixa as chaves só agora, por ação do usuário.
      if (!acceptGroup(group, { interactive: true })) throw new Error('Convite não aceito: grupo inconsistente ou chaves não confirmadas.');
      const response = await emitAck(socket, 'accept_group_invite', { groupID: group.groupID });
      if (!response.success) throw new Error(response.message || 'Não foi possível aceitar o convite.');
      const { success, ...data } = response;
      applyGroupUpdate(data);
      log.info('group', 'invite_accepted', 'Convite aceito: assinatura do criador verificada e chaves dos membros fixadas', { groupID: group.groupID });
      setNotice('Convite aceito.');
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function leaveGroup(group, { decline = false } = {}) {
    const label = `Grupo ${group.groupID.slice(0, 8)}`;
    const ok = window.confirm(decline
      ? `Recusar o convite do ${label}?`
      : `Sair do ${label}? Você deixará de receber as mensagens dele.`);
    if (!ok) return;
    setBusy(true);
    try {
      const response = await emitAck(socket, 'leave_group', { groupID: group.groupID });
      if (!response.success) throw new Error(response.message || 'Não foi possível sair do grupo.');
      setGroups(prev => prev.filter(g => g.groupID !== group.groupID));
      log.info('group', decline ? 'invite_declined' : 'group_left', decline ? 'Convite recusado' : 'Saí do grupo', { groupID: group.groupID });
      if (activeGroupID === group.groupID) setActiveGroupID('');
      setNotice(decline ? 'Convite recusado.' : 'Você saiu do grupo.');
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleIncoming(packet, queued = false, fromHistory = false) {
    try {
      const me = identityRef.current;
      if (!me || packet.receiverID !== me.userID) {
        if (queued) throw new Error('Destinatário inválido.');
        return;
      }

      if (Math.abs(Date.now() - packet.sentAt) > 300000) {
          throw new Error('Carimbo de tempo expirado (Possível ataque de replay).');
      }

      const senderKey = await getPeerKey(packet.senderID);
      const { plaintext, messageId, sentAt } = await runCrypto('decryptAndVerify', packet, me.privateKey, senderKey, me.userID);
      log.info('msg', 'message_decrypted', `Mensagem de ${packet.senderID} verificada e decifrada: assinatura ECDSA ok → ECDH(minha privada, ePub) → HKDF → AES-256-GCM com AAD ok`, {
        from: packet.senderID, messageId, ePub: packet.ePub, ciphertext: packet.ciphertext, plaintextChars: plaintext.length,
        source: fromHistory ? 'histórico' : queued ? 'fila offline' : 'tempo real',
      });

      if (!fromHistory && alreadySeen(messageId)) {
        log.warn('msg', 'replay_ignored', 'Mensagem repetida (mesmo messageId) ignorada', { messageId });
        return;
      }

      rememberMessage({ id: messageId, direction: 'in', peer: packet.senderID, text: plaintext, timestamp: sentAt, queued });
    } catch (error) {
      log.error('msg', 'message_rejected', 'Mensagem descartada', { from: packet?.senderID, messageId: packet?.messageId, reason: error.message, fromHistory });
      if (!fromHistory) setNotice(`Mensagem rejeitada: ${error.message}`);
      if (queued) throw error;
    }
  }

  async function loadConversationHistory(peerID) {
    const me = identityRef.current;
    if (!me || !peerID || !socket.connected) return;

    try {
      const response = await emitAck(socket, 'request_direct_history', { peerID });
      if (!response.success) throw new Error(response.message || 'Falha ao carregar o histórico.');
      const history = Array.isArray(response.messages) ? response.messages : [];

      for (const packet of history) {
        if (packet.receiverID === me.userID) await handleIncoming(packet, false, true);
      }
    } catch (error) {
      setNotice(`Erro ao carregar histórico: ${error.message}`);
    }
  }

  async function handleIncomingGroup(packet, isPending = false) {
    try {
      const me = identityRef.current;
      if (!me || packet.receiverID !== me.userID) {
        if (isPending) throw new Error('Destinatário de grupo inválido.');
        return;
      }

      if (Math.abs(Date.now() - packet.sentAt) > 300000) {
          throw new Error('Mensagem de grupo expirada.');
      }

      const group = groupsRef.current.find(g => g.groupID === packet.groupID);
      if (group && !group.members.includes(packet.senderID)) {
          throw new Error('Remetente intruso detectado fora da lista de membros do grupo.');
      }

      const senderKey = await getPeerKey(packet.senderID);
      const { plaintext, messageId, sentAt } = await runCrypto('decryptGroupAndVerify', packet, me.privateKey, senderKey, me.userID);
      log.info('group', 'group_message_decrypted', `Mensagem de grupo de ${packet.senderID} verificada e decifrada: chave da mensagem desembrulhada (AES-GCM) e texto decifrado`, {
        groupID: packet.groupID, from: packet.senderID, messageId, ePub: packet.ePub, wrappedKey: packet.wrappedKey, ciphertext: packet.ciphertext, plaintextChars: plaintext.length,
      });

      if (alreadySeen(`${packet.groupID}:${messageId}`)) return;

      rememberMessage({ id: messageId, type: 'group', groupID: packet.groupID, peer: packet.senderID, direction: 'in', text: plaintext, timestamp: sentAt });
    } catch (error) {
      log.error('group', 'group_message_rejected', 'Mensagem de grupo descartada', { groupID: packet?.groupID, from: packet?.senderID, reason: error.message });
      setNotice(`Mensagem de grupo rejeitada: ${error.message}`);
      if (isPending) throw error;
    }
  }

  async function sendMessage(event) {
    event.preventDefault();
    if (activeGroupID) {
      setBusy(true);
      try { await sendGroupMessage(); } catch (error) { setNotice(error.message); } finally { setBusy(false); }
      return;
    }

    setBusy(true);
    try {
      const me = identityRef.current;
      const recipient = targetRef.current;

      if (!me) throw new Error('Desbloqueie ou registe uma identidade primeiro.');
      if (!recipient || recipient === me.userID) throw new Error('Escolha outro usuário.');
      if (!draft.trim()) throw new Error('Digite uma mensagem.');

      const recipientKey = await getPeerKey(recipient, { interactive: true });
      const packet = await runCrypto('encryptForRecipient', draft, recipientKey, me.privateKey, me.userID, recipient);
      log.info('msg', 'message_encrypted', `Mensagem para ${recipient} cifrada: chave efêmera → ECDH com a pública dele → HKDF-SHA256 → AES-256-GCM (texto preenchido em blocos de 256 bytes, cabeçalho como AAD) → assinada com ECDSA`, {
        to: recipient, messageId: packet.messageId, algorithm: packet.algorithm, ePub: packet.ePub, iv: packet.iv,
        ciphertext: packet.ciphertext, signature: packet.signature, plaintextChars: draft.length,
      });

      const response = await emitAck(socket, 'send_encrypted_message', packet);
      if (!response.success) throw new Error(response.message || 'Envio recusado.');
      log.info('msg', 'message_sent', response.delivered ? 'Servidor entregou na hora' : 'Destinatário offline: servidor guardou cifrada na fila', { to: recipient, messageId: packet.messageId, delivered: Boolean(response.delivered) });

      rememberMessage({ id: packet.messageId, direction: 'out', peer: recipient, text: draft, timestamp: packet.sentAt });
      setDraft('');
      setNotice(response.delivered ? 'Mensagem encaminhada.' : 'Mensagem armazenada na fila offline.');
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function sendGroupMessage() {
    const me = identityRef.current;
    const group = groups.find(item => item.groupID === activeGroupID);

    if (!me) throw new Error('Registre uma identidade primeiro.');
    if (!group) throw new Error('Grupo não encontrado nesta sessão.');
    if (!draft.trim()) throw new Error('Digite uma mensagem.');

    if (myGroupStatus(group) !== 'accepted') throw new Error('Aceite o convite do grupo antes de enviar mensagens.');

    // Só quem já aceitou o convite recebe a mensagem.
    const recipients = group.groupKeys.filter(item => statusIn(group, item.username) === 'accepted');
    if (!recipients.some(item => item.username !== me.userID)) {
      throw new Error('Ainda ninguém aceitou o convite deste grupo.');
    }

    for (const item of recipients) {
      const state = checkKey(item.username, item.publicKey);
      if (state.status === 'new') {
        pinKey(item.username, item.publicKey);
        continue;
      }
      if (state.status === 'changed') {
        if (item.username === me.userID) {
          acceptNewKey(item.username, item.publicKey);
          continue;
        }
        const accept = window.confirm(
          `A chave pública de "${item.username}" mudou.${state.verified ? '\n\nEsta chave estava VERIFICADA.' : ''}\n\nNovo Fingerprint: ${fingerprint(item.publicKey)}\n\nAceitar a nova chave?`
        );
        if (!accept) throw new Error(`A chave pública de ${item.username} mudou e o envio foi cancelado.`);
        acceptNewKey(item.username, item.publicKey);
        setTrustVersion(v => v + 1);
      }
    }

    const encryptedPacket = await runCrypto('encryptForGroup', draft, group.groupID, recipients, me.privateKey, me.userID);
    log.info('group', 'group_message_encrypted', 'Mensagem de grupo cifrada UMA vez com uma chave aleatória; essa chave é embrulhada (AES-GCM, derivada por ECDH) para cada membro e cada cópia é assinada', {
      groupID: group.groupID, messageId: encryptedPacket.messageId, ePub: encryptedPacket.ePub, ciphertext: encryptedPacket.ciphertext,
      recipients: (encryptedPacket.encryptedBlocks || []).map(block => block.username), plaintextChars: draft.length,
    });
    const response = await emitAck(socket, 'send_group_encrypted_message', encryptedPacket);

    if (!response.success) {
      // Alguém aceitou/saiu entre o último estado conhecido e o envio: atualiza e pede nova tentativa.
      if (response.code === 'GROUP_MEMBERS_CHANGED' && response.group) applyGroupUpdate(response.group);
      throw new Error(response.message || 'Envio recusado.');
    }

    log.info('group', 'group_message_sent', 'Servidor aceitou a mensagem de grupo', { groupID: group.groupID, delivered: response.delivered, queued: response.queued });
    rememberMessage({ id: encryptedPacket.messageId, type: 'group', groupID: group.groupID, peer: me.userID, direction: 'out', text: draft, timestamp: encryptedPacket.sentAt });
    setDraft('');
    setNotice(`Mensagem de grupo encaminhada.`);
  }

  async function createGroup(event) {
    event.preventDefault();
    setBusy(true);
    try {
      const members = groupMembers.split(',').map(normalizeUserID).filter(Boolean);
      const me = identityRef.current;
      if (!me) throw new Error('Desbloqueie ou registe uma identidade primeiro.');

      const allMembers = [...new Set([me.userID, ...members])];
      const newID = newGroupID();
      log.info('group', 'group_create', 'Criando grupo: a lista de membros é assinada com a minha chave (ECDSA) para que ninguém possa alterá-la', { groupID: newID, members: allMembers });

      const response = await emitAck(socket, 'create_group', {
        groupID: newID, members: allMembers, signature: signGroupGrant(me.privateKey, newID, allMembers, me.userID),
      });

      if (!response.success) throw new Error(response.message || 'Não foi possível criar o grupo.');
      log.info('group', 'group_created', 'Grupo criado; os convidados precisam aceitar antes de enviar ou receber', { groupID: response.groupID, memberStatus: response.memberStatus });

      const newGroup = { groupID: response.groupID, members: response.members, groupKeys: response.groupKeys, memberStatus: response.memberStatus, createdBy: response.createdBy || me.userID, signature: response.signature };

      if (!acceptGroup(newGroup)) throw new Error('Grupo inconsistente.');

      setGroups(prev => [...prev.filter(g => g.groupID !== newGroup.groupID), newGroup]);
      setTarget('');
      targetRef.current = '';
      setActiveGroupID(newGroup.groupID);
      setGroupMembers('');
      setNotice('Grupo criado. Os convidados precisam aceitar o convite antes de receber mensagens.');
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
    }
  }

  function openConversation(id) {
    setActiveGroupID(''); setTarget(id); targetRef.current = id;
    loadConversationHistory(id);
  }
  function openGroup(grpID) {
    setTarget(''); targetRef.current = ''; setActiveGroupID(grpID);
  }

  return (
    <main className="shell">
      <header className="topbar">
        <div className="brand-mark">E</div>
        <div>
          <h1>ECDH-Chat</h1>
          <p>Mensagens com criptografia de curva elíptica</p>
        </div>
        <span className={`connection ${status === 'Conectado' ? 'online' : ''}`}>{status}</span>
      </header>

      {notice && (
        <div className="notice" role="status">
          <span>{notice}</span>
          <button className="icon-button" onClick={() => setNotice('')}>×</button>
        </div>
      )}

      {!ready ? (
        <Login
          accounts={accounts}
          hasLegacy={hasLegacyVault()}
          busy={busy}
          onLogin={handleLogin}
          onCreate={handleCreate}
          onRestoreBackup={handleRestoreBackup}
          onRestoreKey={handleRestoreKey}
        />
      ) : (
      <>
      <section className="panel identity-panel">
        <div className="account-bar">
          <div className="account-name">
            <span className="avatar">{(identity?.userID || '?').slice(0, 1).toUpperCase()}</span>
            <div>
              <span className="key-label">Conectado como</span>
              <strong>{identity?.userID}</strong>
            </div>
          </div>
          <div className="button-row">
            <button className="secondary" onClick={reconnect} disabled={busy}>Reconectar</button>
            <button className="secondary" onClick={() => logout()} disabled={busy}>Sair</button>
          </div>
        </div>

        <div className="key-card">
          <div><span className="key-label">Fingerprint da sua chave (confirme com seus contatos)</span><code>{fingerprint(identity.publicKey)}</code></div>
          <p className="muted small">
            Sua chave e o histórico ficam cifrados neste navegador (AES-256-GCM, chave derivada da palavra-passe)
            e são apagados da memória ao sair ou após 15 minutos sem uso. Isso protege os dados guardados no disco;
            não protege contra código malicioso que rode nesta página enquanto a conta está aberta.
          </p>
          <details className="import-details">
            <summary>Backup da chave</summary>
            <p className="muted small">Gera um arquivo cifrado com uma palavra-passe de backup. Sem ele, perder este navegador significa perder a conta.</p>
            <label>Palavra-passe do backup<input type="password" value={backupPasswordInput} onChange={e => setBackupPasswordInput(e.target.value)} placeholder={`Mínimo ${MIN_PASSWORD_LENGTH} caracteres`} autoComplete="new-password" /></label>
            <button className="secondary" onClick={backupIdentity} disabled={busy || validatePassword(backupPasswordInput) !== null}>Baixar backup</button>
          </details>
          <details className="import-details">
            <summary>Apagar meu histórico</summary>
            <p className="muted small">Remove todas as suas mensagens do servidor e deste navegador, e da tela dos contatos que estiverem online. Contatos offline mantêm a cópia local deles.</p>
            <button className="secondary" onClick={deleteAllHistory} disabled={busy}>Apagar todo o histórico</button>
          </details>
          <details className="import-details">
            <summary>Trocar chave de identidade</summary>
            <p className="muted">A chave atual assina a nova chave. As mensagens antigas deixam de ser decifráveis e não é possível trocar a chave se você criou grupos.</p>
            <label>Palavra-passe atual<input type="password" value={currentPassword} onChange={e => setCurrentPassword(e.target.value)} placeholder="Palavra-passe atual" autoComplete="current-password" /></label>
            <label>Nova palavra-passe<input type="password" value={newPassword} onChange={e => setNewPassword(e.target.value)} placeholder={`Mínimo ${MIN_PASSWORD_LENGTH} caracteres (use uma frase)`} autoComplete="new-password" /></label>
            <label className="check-row">
              <input type="checkbox" checked={wipeOnRotate} onChange={e => setWipeOnRotate(e.target.checked)} />
              <span>Apagar também todo o meu histórico (servidor e contatos online) depois da troca</span>
            </label>
            <button className="secondary" onClick={rotateIdentity} disabled={busy || !currentPassword || validatePassword(newPassword) !== null}>Gerar nova chave</button>
          </details>
        </div>
      </section>

      <div className="content-grid">
        <aside className="side-column">
          <section className="panel conversations-panel">
            <div className="section-heading">
              <div><span className="eyebrow">MENSAGENS</span><h2>Conversas</h2></div>
              <span className="count">{conversations.length}</span>
            </div>
            <div className="conversation-search">
              <span aria-hidden="true">⌕</span>
              <input type="search" value={conversationSearch} onChange={e => setConversationSearch(e.target.value)} placeholder="Buscar conversas..." />
            </div>
            <div className="conversation-list">
              {filteredConversations.length > 0 ? (
                filteredConversations.map(conversation => {
                  const lastMessage = conversation.lastMessage;
                  let preview = conversation.online ? 'Online agora' : 'Nenhuma mensagem';
                  if (lastMessage) preview = lastMessage.direction === 'out' ? `Você: ${lastMessage.text}` : lastMessage.text;

                  return (
                    <button type="button" key={conversation.id} className={`conversation-item ${target === conversation.id ? 'active' : ''}`} onClick={() => openConversation(conversation.id)}>
                      <span className="conversation-avatar">
                        {conversation.id.slice(0, 1).toUpperCase()}
                        <span className={`presence-dot ${conversation.online ? 'is-online' : ''}`} />
                      </span>
                      <span className="conversation-copy">
                        <span className="conversation-topline"><strong>{conversation.id}</strong><span className="conversation-time">{lastMessage ? formatTime(lastMessage.timestamp) : ''}</span></span>
                        <span className="conversation-preview">{preview}</span>
                      </span>
                    </button>
                  );
                })
              ) : (<div className="conversation-empty"><p>Nenhuma conversa.</p></div>)}
            </div>
          </section>

          <section className="panel users-panel">
            <div className="section-heading">
              <div><span className="eyebrow">REDE</span><h2>Usuários online</h2></div>
              <span className="count">{users.length}</span>
            </div>
            {users.length ? (
              <ul className="user-list">
                {users.map(id => (
                  <li key={id}>
                    <span className="avatar">{id.slice(0, 1).toUpperCase()}</span>
                    <span className="online-user-name" title={id}>{id}</span>
                    <button className="text-button" onClick={() => openConversation(id)}>Conversar</button>
                  </li>
                ))}
              </ul>
            ) : (<p className="muted">Nenhum usuário online.</p>)}
          </section>

          <section className="panel group-panel">
            <div className="section-heading">
              <div><span className="eyebrow">ETAPA 03</span><h2>Grupos</h2></div>
            </div>
            {groups.some(group => myGroupStatus(group) === 'invited') && (
              <div className="group-conversation-list">
                <span className="key-label">Convites pendentes</span>
                {groups.filter(group => myGroupStatus(group) === 'invited').map(group => (
                  <div key={group.groupID} className="invite-item">
                    <strong>Grupo {group.groupID.slice(0, 8)}</strong>
                    <small>Convite de {group.createdBy} · {group.members.length} participantes</small>
                    <div className="button-row">
                      <button type="button" className="secondary" disabled={busy} onClick={() => acceptInvite(group)}>Aceitar</button>
                      <button type="button" className="secondary" disabled={busy} onClick={() => leaveGroup(group, { decline: true })}>Recusar</button>
                    </div>
                  </div>
                ))}
              </div>
            )}
            {groups.some(group => myGroupStatus(group) === 'accepted') && (
              <div className="group-conversation-list">
                <span className="key-label">Seus grupos</span>
                {groups.filter(group => myGroupStatus(group) === 'accepted').map(group => (
                  <button key={group.groupID} type="button" className={`group-conversation-item ${activeGroupID === group.groupID ? 'active' : ''}`} onClick={() => openGroup(group.groupID)}>
                    <span className="group-avatar">G</span>
                    <span className="group-conversation-copy">
                      <strong>Grupo {group.groupID.slice(0, 8)}</strong>
                      <small>{countAccepted(group)} de {group.members.length} participantes aceitaram</small>
                    </span>
                  </button>
                ))}
              </div>
            )}
            <form onSubmit={createGroup}>
              <label>IDs separados por vírgula<input value={groupMembers} onChange={e => setGroupMembers(e.target.value)} placeholder="bob, carol" /></label>
              <button className="secondary full-width" disabled={busy || !groupMembers.trim()}>Criar grupo</button>
            </form>
          </section>
        </aside>

        <section className="panel chat-panel">
          <div className="chat-header">
            {activeGroupID ? (
              <>
                <span className="conversation-avatar chat-header-avatar group-avatar">G</span>
                <div className="chat-header-copy">
                  <h2>{groups.find(g => g.groupID === activeGroupID) ? `Grupo ${activeGroupID.slice(0, 8)}` : 'Grupo'}</h2>
                  <span>{countAccepted(groups.find(g => g.groupID === activeGroupID))} de {groups.find(g => g.groupID === activeGroupID)?.members.length || 0} participantes aceitaram</span>
                </div>
                {groups.find(g => g.groupID === activeGroupID) && (
                  <button type="button" className="text-button" disabled={busy} onClick={() => leaveGroup(groups.find(g => g.groupID === activeGroupID))}>Sair do grupo</button>
                )}
              </>
            ) : target ? (
              <>
                <span className="conversation-avatar chat-header-avatar">{target.slice(0, 1).toUpperCase()}</span>
                <div className="chat-header-copy">
                  <h2>{target}</h2>
                  {targetPin ? (
                    <span className={`trust-badge ${targetPin.verified ? 'verified' : 'unverified'}`}>
                      {targetPin.verified ? '✔ Chave verificada' : '⚠ Chave NÃO verificada'}
                    </span>
                  ) : (
                    <span className="trust-badge unverified">Sem chave fixada: será pedida a confirmação no primeiro envio</span>
                  )}
                </div>
                <button type="button" className="text-button" disabled={busy} onClick={() => deleteConversation(target)}>Apagar conversa para todos</button>
                {targetPin && (
                  <div className="trust-actions">
                    <code className="trust-fingerprint" title="Fingerprint da chave fixada">{fingerprint(targetPin.key)}</code>
                    {!targetPin.verified && (
                      <button type="button" className="text-button" onClick={() => verifyContact(target)}>Marcar como verificado</button>
                    )}
                  </div>
                )}
              </>
            ) : (
              <div className="chat-header-copy"><h2>Mensagens diretas</h2><span>Selecione uma conversa para começar</span></div>
            )}
          </div>

          <div className="message-list" ref={messageListRef}>
            {!target && !activeGroupID ? (
              <div className="empty-state"><p>Suas conversas em um só lugar.</p></div>
            ) : activeMessages.length === 0 ? (
              <div className="empty-state"><p>Nenhuma mensagem ainda.</p></div>
            ) : (
              activeMessages.map(message => (
                <article key={message.id} className={`message ${message.direction}`}>
                  <span className="message-meta">{message.direction === 'out' ? 'Você' : message.peer} · {formatTime(message.timestamp)}{message.direction === 'in' && verifiedMap[message.peer] !== true && <span className="unverified-tag" title="A chave deste contato ainda não foi verificada"> · ⚠ não verificado</span>}</span>
                  <p>{message.text}</p>
                </article>
              ))
            )}
          </div>

          <form className="composer" onSubmit={sendMessage}>
            <textarea value={draft} onChange={e => setDraft(e.target.value)} placeholder="Digite uma mensagem" rows={3} disabled={(!target && !activeGroupID) || busy} />
            <div className="composer-footer">
              <button disabled={busy || (!target && !activeGroupID) || !draft.trim()}>Cifrar e enviar ↗</button>
            </div>
          </form>
        </section>
      </div>
      </>
      )}
      <LogPanel />
    </main>
  );
}