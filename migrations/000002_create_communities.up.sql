CREATE TABLE communities (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_id BIGINT NOT NULL REFERENCES users(id),
    name VARCHAR(100) NOT NULL UNIQUE,
    slug VARCHAR(100) NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    visibility VARCHAR(20) NOT NULL DEFAULT 'public',
    post_policy VARCHAR(20) NOT NULL DEFAULT 'immediate',
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ,

    CONSTRAINT communities_visibility_check CHECK (visibility IN ('public', 'private')),
    CONSTRAINT communities_post_policy_check CHECK (post_policy IN ('immediate', 'approval')),
    CONSTRAINT communities_name_length_check CHECK (char_length(name) BETWEEN 3 AND 100),
    CONSTRAINT communities_slug_format_check CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
    CONSTRAINT communities_description_length_check CHECK (char_length(description) <= 2000)
);

CREATE TABLE community_members (
    community_id BIGINT NOT NULL REFERENCES communities(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role VARCHAR(20) NOT NULL DEFAULT 'member',
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    joined_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (community_id, user_id),
    CONSTRAINT community_members_role_check CHECK (role IN ('owner', 'admin', 'member')),
    CONSTRAINT community_members_status_check CHECK (status IN ('pending', 'active'))
);

CREATE INDEX community_members_user_idx ON community_members (user_id, status);

