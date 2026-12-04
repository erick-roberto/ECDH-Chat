import { useState } from 'react';
import { validatePassword, MIN_PASSWORD_LENGTH } from './vault';
import { validateUserID, normalizeUserID, ID_HINT } from './accounts';

// Tela inicial: entrar numa conta existente ou criar uma conta nova.
// Esta tela só coleta os dados e chama os callbacks; quem cria/abre cofres e
// conversa com o servidor é o App.
export default function Login({
  accounts, hasLegacy, busy, onLogin, onCreate, onRestoreBackup, onRestoreKey,
}) {
  const [tab, setTab] = useState('login');

  const [loginID, setLoginID] = useState(accounts.length === 1 ? accounts[0] : '');
  const [loginPassword, setLoginPassword] = useState('');

  const [newID, setNewID] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [understood, setUnderstood] = useState(false);

  const [restoreMode, setRestoreMode] = useState('backup');
  const [restoreID, setRestoreID] = useState('');
  const [backupFile, setBackupFile] = useState(null);
  const [backupPassword, setBackupPassword] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [localPassword, setLocalPassword] = useState('');

  const idProblem = newID ? validateUserID(newID) : null;
  const passwordProblem = newPassword ? validatePassword(newPassword) : null;
  const mismatch = confirmPassword.length > 0 && confirmPassword !== newPassword;
  const canCreate =
    !busy && newID && !idProblem && newPassword && !passwordProblem &&
    confirmPassword === newPassword && understood;

  function submitLogin(event) {
    event.preventDefault();
    onLogin({ userID: normalizeUserID(loginID), password: loginPassword });
  }

  function submitCreate(event) {
    event.preventDefault();
    if (!canCreate) return;
    onCreate({ userID: normalizeUserID(newID), password: newPassword });
  }

  async function submitRestore(event) {
    event.preventDefault();
    if (restoreMode === 'backup') {
      const text = backupFile ? await backupFile.text() : '';
      onRestoreBackup({ text, backupPassword, localPassword });
    } else {
      onRestoreKey({ userID: normalizeUserID(restoreID), privateKey, localPassword });
    }
  }

  const restoreValid =
    !busy && !validatePassword(localPassword) &&
    (restoreMode === 'backup'
      ? backupFile && backupPassword
      : restoreID && !validateUserID(restoreID) && privateKey.trim());

  return (
    <section className="panel login-card" aria-labelledby="login-title">
      <div className="login-heading">
        <div className="brand-mark" aria-hidden="true">E</div>
        <div>
          <h2 id="login-title">{tab === 'login' ? 'Entrar' : 'Criar conta'}</h2>
          <p className="muted">
            {tab === 'login'
              ? 'Entre com uma conta que já existe.'
              : 'Sua chave secreta é gerada neste navegador e nunca sai dele.'}
          </p>
        </div>
      </div>

      <div className="login-tabs" role="tablist">
        <button
          type="button" role="tab" aria-selected={tab === 'login'}
          className={tab === 'login' ? 'tab active' : 'tab'} onClick={() => setTab('login')}
        >Entrar</button>
        <button
          type="button" role="tab" aria-selected={tab === 'create'}
          className={tab === 'create' ? 'tab active' : 'tab'} onClick={() => setTab('create')}
        >Criar conta</button>
      </div>

      {tab === 'login' ? (
        <>
          <form onSubmit={submitLogin} className="login-form">
            <label>Nome de usuário
              <input
                value={loginID} onChange={e => setLoginID(e.target.value)} list="local-accounts"
                placeholder="ex.: alice" autoComplete="username" maxLength={32} autoFocus
              />
              <datalist id="local-accounts">{accounts.map(id => <option key={id} value={id} />)}</datalist>
            </label>
            <label>Palavra-passe
              <input
                type="password" value={loginPassword} onChange={e => setLoginPassword(e.target.value)}
                placeholder="Palavra-passe da conta" autoComplete="current-password"
              />
            </label>
            {hasLegacy && (
              <p className="muted small">
                Há uma conta do formato antigo neste navegador. Informe o nome de usuário e a palavra-passe de antes:
                ela será migrada para o novo cofre.
              </p>
            )}
            <button type="submit" disabled={busy || !loginID.trim() || !loginPassword}>
              {busy ? 'Entrando…' : 'Entrar'}
            </button>
          </form>

          <details className="import-details">
            <summary>Esta conta não está neste navegador</summary>
            <p className="muted small">
              Restaure a sua chave a partir de um backup ou da chave privada e defina uma palavra-passe para este navegador.
            </p>
            <form onSubmit={submitRestore} className="login-form">
              <div className="login-tabs">
                <button type="button" className={restoreMode === 'backup' ? 'tab active' : 'tab'} onClick={() => setRestoreMode('backup')}>Arquivo de backup</button>
                <button type="button" className={restoreMode === 'key' ? 'tab active' : 'tab'} onClick={() => setRestoreMode('key')}>Chave privada</button>
              </div>
              {restoreMode === 'backup' ? (
                <>
                  <label>Arquivo de backup (.json)
                    <input type="file" accept="application/json,.json" onChange={e => setBackupFile(e.target.files?.[0] || null)} />
                  </label>
                  <label>Palavra-passe do backup
                    <input type="password" value={backupPassword} onChange={e => setBackupPassword(e.target.value)} autoComplete="off" />
                  </label>
                </>
              ) : (
                <>
                  <label>Nome de usuário
                    <input value={restoreID} onChange={e => setRestoreID(e.target.value)} maxLength={32} autoComplete="off" />
                  </label>
                  <label>Chave privada (64 caracteres hexadecimais)
                    <input value={privateKey} onChange={e => setPrivateKey(e.target.value)} autoComplete="off" spellCheck="false" />
                  </label>
                </>
              )}
              <label>Nova palavra-passe para este navegador
                <input
                  type="password" value={localPassword} onChange={e => setLocalPassword(e.target.value)}
                  placeholder={`Mínimo ${MIN_PASSWORD_LENGTH} caracteres (use uma frase)`} autoComplete="new-password"
                />
              </label>
              {localPassword && validatePassword(localPassword) && <p className="field-error">{validatePassword(localPassword)}</p>}
              <button type="submit" className="secondary" disabled={!restoreValid}>Restaurar e entrar</button>
            </form>
          </details>
        </>
      ) : (
        <form onSubmit={submitCreate} className="login-form">
          <label>Nome de usuário
            <input
              value={newID} onChange={e => setNewID(e.target.value)} placeholder="ex.: alice"
              autoComplete="username" maxLength={32} autoFocus aria-invalid={Boolean(idProblem)}
            />
          </label>
          {idProblem ? <p className="field-error">{idProblem}</p> : <p className="muted small">{ID_HINT}</p>}

          <label>Palavra-passe
            <input
              type="password" value={newPassword} onChange={e => setNewPassword(e.target.value)}
              placeholder={`Mínimo ${MIN_PASSWORD_LENGTH} caracteres (use uma frase)`} autoComplete="new-password"
              aria-invalid={Boolean(passwordProblem)}
            />
          </label>
          {passwordProblem && <p className="field-error">{passwordProblem}</p>}

          <label>Confirmar palavra-passe
            <input
              type="password" value={confirmPassword} onChange={e => setConfirmPassword(e.target.value)}
              autoComplete="new-password" aria-invalid={mismatch}
            />
          </label>
          {mismatch && <p className="field-error">As palavras-passe não são iguais.</p>}

          <label className="check-row">
            <input type="checkbox" checked={understood} onChange={e => setUnderstood(e.target.checked)} />
            <span>
              Entendo que a palavra-passe não pode ser recuperada: se eu a perder e não tiver um backup,
              perco a conta e as conversas.
            </span>
          </label>

          <button type="submit" disabled={!canCreate}>{busy ? 'Criando…' : 'Criar conta'}</button>
        </form>
      )}
    </section>
  );
}
