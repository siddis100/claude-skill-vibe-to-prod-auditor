-- Initial Supabase schema migration
CREATE TABLE profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id),
  email TEXT NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE orders (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id UUID NOT NULL,
  total_cents INTEGER NOT NULL CHECK (total_cents >= 0),
  status TEXT DEFAULT 'pending'
);

CREATE TABLE api_keys (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL,
  secret_hash TEXT NOT NULL,
  scopes TEXT[] DEFAULT '{}'
);

-- Overly broad public grants
GRANT ALL ON TABLE profiles TO PUBLIC;
GRANT ALL ON TABLE orders TO PUBLIC;
GRANT ALL ON TABLE api_keys TO PUBLIC;

-- No RLS policies created anywhere
