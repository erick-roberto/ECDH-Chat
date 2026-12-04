-- Consentimento em grupos (convite / aceite / saída).
-- O backend aplica este mesmo comando no startup (ensureGroupSchema); o arquivo
-- existe para quem prefere rodar a migração manualmente ou revisá-la antes.
--
-- Linhas existentes ficam 'accepted': grupos criados antes da mudança continuam
-- funcionando sem que ninguém precise aceitar de novo.
-- Valores usados pela aplicação: 'accepted' | 'invited' | 'left'.
ALTER TABLE group_members
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'accepted';
