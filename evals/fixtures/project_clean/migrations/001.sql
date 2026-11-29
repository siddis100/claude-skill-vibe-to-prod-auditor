CREATE TABLE profiles (
  id UUID PRIMARY KEY,
  email TEXT NOT NULL
);

CREATE TABLE orders (
  id BIGINT PRIMARY KEY,
  user_id UUID NOT NULL,
  total_cents INTEGER NOT NULL
);

ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY profiles_owner ON profiles
  FOR ALL USING (auth.uid() = id);

CREATE POLICY orders_owner ON orders
  FOR ALL USING (auth.uid() = user_id);
