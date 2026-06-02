-- ----------------------------------------------------------------------------
-- Защищаемая схема приложения + служебная таблица модуля SDM.
-- Соответствует разделу 5 ТЗ.
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS users (
    id          BIGSERIAL PRIMARY KEY,
    login       VARCHAR(64) UNIQUE NOT NULL,
    password    VARCHAR(128)       NOT NULL,
    created_at  TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS items (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT      NOT NULL REFERENCES users(id),
    name        VARCHAR(128) NOT NULL,
    description TEXT,
    created_at  TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS items_user_id_idx ON items(user_id);

-- ----------------------------------------------------------------------------
-- Таблица инцидентов, в неё пишет sdm_proxy через libpq.
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS sdm_incidents (
    id          BIGSERIAL PRIMARY KEY,
    detected_at TIMESTAMP DEFAULT NOW(),
    source_ip   INET,
    db_user     VARCHAR(64),
    query_text  TEXT,
    rule_name   VARCHAR(64),
    verdict     VARCHAR(16)
);

CREATE INDEX IF NOT EXISTS sdm_incidents_detected_at_idx
    ON sdm_incidents (detected_at DESC);
CREATE INDEX IF NOT EXISTS sdm_incidents_rule_name_idx
    ON sdm_incidents (rule_name);

-- ----------------------------------------------------------------------------
-- Роль для модуля. От её имени SDM пишет инциденты.
-- ----------------------------------------------------------------------------

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sdm') THEN
        CREATE ROLE sdm LOGIN PASSWORD 'change_me_in_prod';
    END IF;
END
$$;

GRANT CONNECT ON DATABASE app TO sdm;
GRANT INSERT, SELECT ON sdm_incidents TO sdm;
GRANT USAGE, SELECT ON SEQUENCE sdm_incidents_id_seq TO sdm;

-- ----------------------------------------------------------------------------
-- Seed: 10 пользователей, по несколько items на каждого.
-- ----------------------------------------------------------------------------

INSERT INTO users (login, password) VALUES
    ('alice',   'pbkdf2$...'),
    ('bob',     'pbkdf2$...'),
    ('carol',   'pbkdf2$...'),
    ('dave',    'pbkdf2$...'),
    ('eve',     'pbkdf2$...'),
    ('frank',   'pbkdf2$...'),
    ('grace',   'pbkdf2$...'),
    ('heidi',   'pbkdf2$...'),
    ('ivan',    'pbkdf2$...'),
    ('judy',    'pbkdf2$...')
ON CONFLICT (login) DO NOTHING;

INSERT INTO items (user_id, name, description) VALUES
    ((SELECT id FROM users WHERE login='alice'), 'pen',      'blue ink'),
    ((SELECT id FROM users WHERE login='alice'), 'notebook', 'A5, 96 pages'),
    ((SELECT id FROM users WHERE login='bob'),   'mug',      'ceramic, 350ml'),
    ((SELECT id FROM users WHERE login='carol'), 'keyboard', '60%, hot-swap'),
    ((SELECT id FROM users WHERE login='dave'),  'monitor',  '27", 1440p'),
    ((SELECT id FROM users WHERE login='eve'),   'mouse',    'ergonomic'),
    ((SELECT id FROM users WHERE login='frank'), 'lamp',     'LED 9W'),
    ((SELECT id FROM users WHERE login='grace'), 'chair',    'mesh back'),
    ((SELECT id FROM users WHERE login='heidi'), 'cable',    'USB-C 1m'),
    ((SELECT id FROM users WHERE login='ivan'),  'router',   'Wi-Fi 6');
