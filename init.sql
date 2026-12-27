-- =====================================================================
-- TWEA Online Family: database initialization (Supabase / Postgres 17)
--
-- Recreates the public schema as it currently exists in project
-- mmzmrlexqcrfdjvbllnb: tables, constraints, indexes, functions,
-- triggers, row level security (RLS) and policies.
--
-- Run in a NEW project's SQL editor or with apply_migration. This file
-- does NOT contain data. It does not run against the live project.
--
-- Requires Supabase Auth (uses auth.users and auth.uid()/auth.jwt()).
--
-- KNOWN ISSUES CARRIED OVER FROM THE LIVE DATABASE (review before go-live):
--  1. twea_create_store_order is SECURITY DEFINER and executable by anon.
--  2. store_orders and store_order_items allow anonymous inserts.
--  3. Admin/staff checks use one hard-coded email (humblevideo@gmail.com)
--     plus app_metadata.role = 'admin'. Change in twea_is_admin/twea_is_staff.
--  4. Leaked password protection is an Auth setting, not SQL. Enable it
--     in the Supabase dashboard (Auth settings).
--  5. Multiple permissive SELECT/INSERT policies on products,
--     store_order_items and others (performance warning).
--  6. Unused objects kept out of this file: handle_new_user() and
--     sync_membership_application_status() exist in the live DB but no
--     trigger uses them. Only twea_on_auth_user_created is active.
--  7. Donations default currency is NGN; the site formats money as USD.
-- =====================================================================

BEGIN;

-- ---------------------------------------------------------------------
-- Helper functions
-- ---------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.twea_is_admin()
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path TO ''
AS $$
  select
    lower(coalesce(auth.jwt() ->> 'email', '')) = 'humblevideo@gmail.com'
    and coalesce(auth.jwt() -> 'app_metadata' ->> 'role' = 'admin', false);
$$;

CREATE OR REPLACE FUNCTION public.twea_is_staff()
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path TO ''
AS $$
  SELECT
    LOWER(COALESCE(auth.jwt() ->> 'email', '')) = 'humblevideo@gmail.com'
    AND COALESCE(auth.jwt() -> 'app_metadata' ->> 'role' = 'admin', FALSE);
$$;

CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path TO ''
AS $$
begin
  new.updated_at = now();
  return new;
end;
$$;

CREATE OR REPLACE FUNCTION public.protect_donation_status()
RETURNS trigger
LANGUAGE plpgsql
SET search_path TO ''
AS $$
begin
  if tg_op = 'INSERT' and new.payment_status <> 'pending' then
    raise exception 'New donation records must be pending verification';
  end if;
  if tg_op = 'UPDATE'
     and new.payment_status is distinct from old.payment_status
     and not coalesce(auth.jwt()->'app_metadata'->>'role' = 'admin', false) then
    raise exception 'Only a church administrator can change payment status';
  end if;
  return new;
end;
$$;

CREATE OR REPLACE FUNCTION public.protect_profile_status()
RETURNS trigger
LANGUAGE plpgsql
SET search_path TO ''
AS $$
begin
  if new.member_status is distinct from old.member_status
     and not coalesce(auth.jwt()->'app_metadata'->>'role' = 'admin', false) then
    raise exception 'Only a church administrator can change member status';
  end if;
  return new;
end;
$$;

-- Runs when a new auth user is created: creates their profile and an approved membership application.
CREATE OR REPLACE FUNCTION public.twea_create_profile_for_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $$
DECLARE
  interests TEXT[] := '{}';
BEGIN
  IF jsonb_typeof(NEW.raw_user_meta_data -> 'ministry_interest') = 'array' THEN
    SELECT COALESCE(array_agg(value), '{}')
    INTO interests
    FROM jsonb_array_elements_text(NEW.raw_user_meta_data -> 'ministry_interest') AS x(value);
  END IF;

  INSERT INTO public.profiles (id, full_name, phone, member_status)
  VALUES (
    NEW.id,
    COALESCE(NEW.raw_user_meta_data ->> 'full_name', ''),
    COALESCE(NEW.raw_user_meta_data ->> 'phone', ''),
    'active'
  )
  ON CONFLICT (id)
  DO UPDATE SET
    full_name = EXCLUDED.full_name,
    phone = EXCLUDED.phone,
    member_status = 'active',
    updated_at = NOW();

  INSERT INTO public.membership_applications (
    user_id, full_name, phone, email, residential_address, date_of_birth,
    gender, marital_status, occupation, emergency_contact_name,
    emergency_contact_phone, previous_church, baptism_status,
    ministry_interest, reason_for_joining, status
  )
  VALUES (
    NEW.id,
    COALESCE(NEW.raw_user_meta_data ->> 'full_name', ''),
    COALESCE(NEW.raw_user_meta_data ->> 'phone', ''),
    COALESCE(NEW.email, ''),
    COALESCE(NEW.raw_user_meta_data ->> 'residential_address', 'Not provided'),
    NULLIF(NEW.raw_user_meta_data ->> 'date_of_birth', '')::date,
    NULLIF(NEW.raw_user_meta_data ->> 'gender', ''),
    NULLIF(NEW.raw_user_meta_data ->> 'marital_status', ''),
    NULLIF(NEW.raw_user_meta_data ->> 'occupation', ''),
    NULLIF(NEW.raw_user_meta_data ->> 'emergency_contact_name', ''),
    NULLIF(NEW.raw_user_meta_data ->> 'emergency_contact_phone', ''),
    NULLIF(NEW.raw_user_meta_data ->> 'previous_church', ''),
    NULLIF(NEW.raw_user_meta_data ->> 'baptism_status', ''),
    interests,
    NULLIF(NEW.raw_user_meta_data ->> 'reason_for_joining', ''),
    'approved'
  )
  ON CONFLICT (user_id)
  DO NOTHING;

  RETURN NEW;
END;
$$;

-- Store checkout. Creates an order and its items, and reduces stock.
CREATE OR REPLACE FUNCTION public.twea_create_store_order(p_customer_name text, p_customer_phone text, p_delivery_address text, p_items jsonb)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $$
declare v_order_id uuid; v_total numeric(12,2):=0; v_item jsonb; v_product public.products%rowtype; v_qty integer;
begin
 if length(trim(coalesce(p_customer_name,'')))<2 or length(trim(coalesce(p_customer_phone,'')))<7
 or length(trim(coalesce(p_delivery_address,'')))<5 or jsonb_typeof(p_items)<>'array'
 or jsonb_array_length(p_items)<1 then raise exception 'Please provide valid customer details and at least one item.'; end if;
 for v_item in select value from jsonb_array_elements(p_items) loop
  v_qty:=(v_item->>'quantity')::integer;
  if v_qty<1 or v_qty>50 then raise exception 'Invalid item quantity.'; end if;
  select * into v_product from public.products where id=(v_item->>'product_id')::uuid and is_published=true for update;
  if not found then raise exception 'A selected product is unavailable.'; end if;
  if v_product.stock_quantity>0 and v_product.stock_quantity<v_qty then raise exception 'Insufficient stock for %.',v_product.name; end if;
  v_total:=v_total+(v_product.price*v_qty);
 end loop;
 insert into public.store_orders(user_id,customer_name,customer_phone,delivery_address,total_amount,payment_status)
 values(auth.uid(),trim(p_customer_name),trim(p_customer_phone),trim(p_delivery_address),v_total,'pay_on_delivery') returning id into v_order_id;
 for v_item in select value from jsonb_array_elements(p_items) loop
  v_qty:=(v_item->>'quantity')::integer;
  select * into v_product from public.products where id=(v_item->>'product_id')::uuid and is_published=true for update;
  insert into public.store_order_items(order_id,product_id,product_name,unit_price,quantity)
  values(v_order_id,v_product.id,v_product.name,v_product.price,v_qty);
  if v_product.stock_quantity>0 then update public.products set stock_quantity=stock_quantity-v_qty,updated_at=now() where id=v_product.id; end if;
 end loop;
 return v_order_id;
end;
$$;

-- ---------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid NOT NULL PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  full_name text,
  phone text,
  avatar_url text,
  member_status text NOT NULL DEFAULT 'active',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT profiles_member_status_check CHECK (member_status = ANY (ARRAY['pending','active','inactive']))
);

CREATE TABLE IF NOT EXISTS public.membership_applications (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id uuid NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE CASCADE,
  full_name text NOT NULL,
  phone text NOT NULL,
  email text NOT NULL,
  residential_address text NOT NULL,
  date_of_birth date,
  gender text,
  marital_status text,
  occupation text,
  emergency_contact_name text,
  emergency_contact_phone text,
  previous_church text,
  baptism_status text,
  ministry_interest text[] NOT NULL DEFAULT '{}'::text[],
  reason_for_joining text,
  status text NOT NULL DEFAULT 'approved',
  admin_notes text,
  reviewed_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  reviewed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT membership_applications_full_name_check CHECK (char_length(trim(both from full_name)) BETWEEN 2 AND 150),
  CONSTRAINT membership_applications_phone_check CHECK (char_length(trim(both from phone)) BETWEEN 7 AND 30),
  CONSTRAINT membership_applications_residential_address_check CHECK (char_length(trim(both from residential_address)) BETWEEN 2 AND 500),
  CONSTRAINT membership_applications_gender_check CHECK (gender IS NULL OR gender = ANY (ARRAY['female','male','prefer_not_to_say'])),
  CONSTRAINT membership_applications_marital_status_check CHECK (marital_status IS NULL OR marital_status = ANY (ARRAY['single','married','widowed','divorced','prefer_not_to_say'])),
  CONSTRAINT membership_applications_baptism_status_check CHECK (baptism_status IS NULL OR baptism_status = ANY (ARRAY['baptized','not_baptized','in_preparation','prefer_not_to_say'])),
  CONSTRAINT membership_applications_status_check CHECK (status = ANY (ARRAY['pending','approved','rejected']))
);

CREATE TABLE IF NOT EXISTS public.announcements (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  title text NOT NULL,
  message text NOT NULL,
  priority text NOT NULL DEFAULT 'normal',
  starts_at timestamptz,
  ends_at timestamptz,
  is_published boolean NOT NULL DEFAULT false,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT announcements_priority_check CHECK (priority = ANY (ARRAY['normal','important','urgent']))
);

CREATE TABLE IF NOT EXISTS public.contact_messages (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  name text NOT NULL,
  email text,
  phone text,
  subject text,
  message text NOT NULL,
  status text NOT NULL DEFAULT 'new',
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT contact_messages_message_check CHECK (char_length(message) BETWEEN 5 AND 5000),
  CONSTRAINT contact_messages_status_check CHECK (status = ANY (ARRAY['new','in_progress','resolved']))
);

CREATE TABLE IF NOT EXISTS public.devotionals (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  title text NOT NULL,
  devotional_date date NOT NULL UNIQUE,
  bible_reading text[] NOT NULL DEFAULT '{}'::text[],
  body text NOT NULL,
  prophetic_declarations text[] NOT NULL DEFAULT '{}'::text[],
  image_url text,
  is_published boolean NOT NULL DEFAULT false,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.donations (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  donor_name text,
  amount numeric(12,2) NOT NULL,
  currency text NOT NULL DEFAULT 'NGN',
  giving_type text NOT NULL DEFAULT 'offering',
  payment_reference text,
  payment_status text NOT NULL DEFAULT 'pending',
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT donations_amount_check CHECK (amount > 0),
  CONSTRAINT donations_payment_status_check CHECK (payment_status = ANY (ARRAY['pending','confirmed','failed']))
);

CREATE TABLE IF NOT EXISTS public.events (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  title text NOT NULL,
  description text,
  venue text,
  starts_at timestamptz NOT NULL,
  ends_at timestamptz,
  image_url text,
  is_published boolean NOT NULL DEFAULT false,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.member_followups (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  member_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  assigned_to uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  subject text NOT NULL,
  notes text,
  status text NOT NULL DEFAULT 'open',
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT member_followups_status_check CHECK (status = ANY (ARRAY['open','contacted','completed']))
);

CREATE TABLE IF NOT EXISTS public.ministries (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  name text NOT NULL,
  description text,
  leader_name text,
  image_url text,
  is_published boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.prayer_requests (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  requester_name text,
  request_text text NOT NULL,
  is_confidential boolean NOT NULL DEFAULT true,
  status text NOT NULL DEFAULT 'received',
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT prayer_requests_request_text_check CHECK (char_length(request_text) BETWEEN 5 AND 5000),
  CONSTRAINT prayer_requests_status_check CHECK (status = ANY (ARRAY['received','praying','follow_up','answered','closed']))
);

CREATE TABLE IF NOT EXISTS public.products (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  name text NOT NULL,
  description text NOT NULL DEFAULT '',
  price numeric(12,2) NOT NULL,
  image_url text,
  category text NOT NULL DEFAULT 'Resources',
  stock_quantity integer NOT NULL DEFAULT 0,
  is_published boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT products_price_check CHECK (price >= 0),
  CONSTRAINT products_stock_quantity_check CHECK (stock_quantity >= 0)
);

CREATE TABLE IF NOT EXISTS public.sermons (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  title text NOT NULL,
  preacher text,
  scripture_reference text,
  summary text,
  video_url text,
  audio_url text,
  thumbnail_url text,
  preached_at date,
  is_published boolean NOT NULL DEFAULT false,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.site_settings (
  key text NOT NULL PRIMARY KEY,
  value jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.store_orders (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  customer_name text NOT NULL,
  customer_email text,
  customer_phone text NOT NULL,
  delivery_address text NOT NULL,
  total_amount numeric(12,2) NOT NULL,
  status text NOT NULL DEFAULT 'pending',
  payment_status text NOT NULL DEFAULT 'pending',
  notes text,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT store_orders_total_amount_check CHECK (total_amount >= 0),
  CONSTRAINT store_orders_status_check CHECK (status = ANY (ARRAY['pending','confirmed','processing','completed','cancelled'])),
  CONSTRAINT store_orders_payment_status_check CHECK (payment_status = ANY (ARRAY['pending','paid','failed','pay_on_delivery']))
);

CREATE TABLE IF NOT EXISTS public.store_order_items (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  order_id uuid NOT NULL REFERENCES public.store_orders(id) ON DELETE CASCADE,
  product_id uuid REFERENCES public.products(id) ON DELETE SET NULL,
  product_name text NOT NULL,
  unit_price numeric(12,2) NOT NULL,
  quantity integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT store_order_items_quantity_check CHECK (quantity > 0),
  CONSTRAINT store_order_items_unit_price_check CHECK (unit_price >= 0)
);

CREATE TABLE IF NOT EXISTS public.sunday_school_lessons (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  title text NOT NULL,
  lesson_date date,
  bible_text text[] NOT NULL DEFAULT '{}'::text[],
  introduction text,
  lesson_content text NOT NULL DEFAULT '',
  discussion_questions text[] NOT NULL DEFAULT '{}'::text[],
  is_published boolean NOT NULL DEFAULT false,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.testimonies (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  display_name text,
  testimony text NOT NULL,
  is_anonymous boolean NOT NULL DEFAULT false,
  is_published boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT testimonies_testimony_check CHECK (char_length(testimony) BETWEEN 5 AND 5000)
);

-- ---------------------------------------------------------------------
-- Indexes
-- ---------------------------------------------------------------------

CREATE INDEX IF NOT EXISTS announcements_created_by_idx ON public.announcements (created_by);
CREATE INDEX IF NOT EXISTS devotionals_created_by_idx ON public.devotionals (created_by);
CREATE INDEX IF NOT EXISTS devotionals_published_date_idx ON public.devotionals (is_published, devotional_date DESC);
CREATE INDEX IF NOT EXISTS donations_user_id_idx ON public.donations (user_id);
CREATE INDEX IF NOT EXISTS events_created_by_idx ON public.events (created_by);
CREATE INDEX IF NOT EXISTS events_published_starts_at_idx ON public.events (is_published, starts_at DESC);
CREATE INDEX IF NOT EXISTS member_followups_assigned_to_idx ON public.member_followups (assigned_to);
CREATE INDEX IF NOT EXISTS member_followups_member_id_idx ON public.member_followups (member_id);
CREATE INDEX IF NOT EXISTS membership_applications_status_created_idx ON public.membership_applications (status, created_at DESC);
CREATE INDEX IF NOT EXISTS prayer_requests_user_id_idx ON public.prayer_requests (user_id);
CREATE INDEX IF NOT EXISTS products_published_idx ON public.products (is_published, category);
CREATE INDEX IF NOT EXISTS sermons_created_by_idx ON public.sermons (created_by);
CREATE INDEX IF NOT EXISTS sermons_published_date_idx ON public.sermons (is_published, preached_at DESC);
CREATE INDEX IF NOT EXISTS store_order_items_order_idx ON public.store_order_items (order_id);
CREATE INDEX IF NOT EXISTS store_orders_user_created_idx ON public.store_orders (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS sunday_school_lessons_created_by_idx ON public.sunday_school_lessons (created_by);
CREATE INDEX IF NOT EXISTS testimonies_user_id_idx ON public.testimonies (user_id);

-- ---------------------------------------------------------------------
-- Triggers
-- ---------------------------------------------------------------------

-- Auth: create profile and membership application for each new user.
DROP TRIGGER IF EXISTS twea_on_auth_user_created ON auth.users;
CREATE TRIGGER twea_on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.twea_create_profile_for_new_user();

DROP TRIGGER IF EXISTS profiles_set_updated_at ON public.profiles;
CREATE TRIGGER profiles_set_updated_at
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS protect_profile_status_trigger ON public.profiles;
CREATE TRIGGER protect_profile_status_trigger
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.protect_profile_status();

DROP TRIGGER IF EXISTS protect_donation_status_trigger ON public.donations;
CREATE TRIGGER protect_donation_status_trigger
  BEFORE INSERT OR UPDATE ON public.donations
  FOR EACH ROW EXECUTE FUNCTION public.protect_donation_status();

-- ---------------------------------------------------------------------
-- Row Level Security
-- ---------------------------------------------------------------------

ALTER TABLE public.announcements ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.contact_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.devotionals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.donations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.member_followups ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.membership_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ministries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.prayer_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.products ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sermons ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.site_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.store_order_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.store_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sunday_school_lessons ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.testimonies ENABLE ROW LEVEL SECURITY;

-- announcements
DROP POLICY IF EXISTS "Published announcements are public" ON public.announcements;
CREATE POLICY "Published announcements are public" ON public.announcements FOR SELECT TO anon, authenticated USING (is_published OR (SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff delete announcements" ON public.announcements;
CREATE POLICY "Staff delete announcements" ON public.announcements FOR DELETE TO authenticated USING ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff insert announcements" ON public.announcements;
CREATE POLICY "Staff insert announcements" ON public.announcements FOR INSERT TO authenticated WITH CHECK ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff update announcements" ON public.announcements;
CREATE POLICY "Staff update announcements" ON public.announcements FOR UPDATE TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- contact_messages
DROP POLICY IF EXISTS "Anyone can send contact message" ON public.contact_messages;
CREATE POLICY "Anyone can send contact message" ON public.contact_messages FOR INSERT TO anon, authenticated WITH CHECK (true);
DROP POLICY IF EXISTS "Staff read contact messages" ON public.contact_messages;
CREATE POLICY "Staff read contact messages" ON public.contact_messages FOR SELECT TO authenticated USING ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff update contact messages" ON public.contact_messages;
CREATE POLICY "Staff update contact messages" ON public.contact_messages FOR UPDATE TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- devotionals
DROP POLICY IF EXISTS "Published devotionals are public" ON public.devotionals;
CREATE POLICY "Published devotionals are public" ON public.devotionals FOR SELECT TO anon, authenticated USING (is_published OR (SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff delete devotionals" ON public.devotionals;
CREATE POLICY "Staff delete devotionals" ON public.devotionals FOR DELETE TO authenticated USING ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff insert devotionals" ON public.devotionals;
CREATE POLICY "Staff insert devotionals" ON public.devotionals FOR INSERT TO authenticated WITH CHECK ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff update devotionals" ON public.devotionals;
CREATE POLICY "Staff update devotionals" ON public.devotionals FOR UPDATE TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- donations
DROP POLICY IF EXISTS "Donors create own donation record" ON public.donations;
CREATE POLICY "Donors create own donation record" ON public.donations FOR INSERT TO authenticated WITH CHECK ((user_id = (SELECT auth.uid())) OR user_id IS NULL);
DROP POLICY IF EXISTS "Donors view own donations or staff" ON public.donations;
CREATE POLICY "Donors view own donations or staff" ON public.donations FOR SELECT TO authenticated USING ((user_id = (SELECT auth.uid())) OR (SELECT public.twea_is_staff()));

-- events
DROP POLICY IF EXISTS "Published events are public" ON public.events;
CREATE POLICY "Published events are public" ON public.events FOR SELECT TO anon, authenticated USING (is_published OR (SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff delete events" ON public.events;
CREATE POLICY "Staff delete events" ON public.events FOR DELETE TO authenticated USING ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff insert events" ON public.events;
CREATE POLICY "Staff insert events" ON public.events FOR INSERT TO authenticated WITH CHECK ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff update events" ON public.events;
CREATE POLICY "Staff update events" ON public.events FOR UPDATE TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- member_followups
DROP POLICY IF EXISTS "Staff manage followups" ON public.member_followups;
CREATE POLICY "Staff manage followups" ON public.member_followups FOR ALL TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- membership_applications
DROP POLICY IF EXISTS "Applicants and staff can view applications" ON public.membership_applications;
CREATE POLICY "Applicants and staff can view applications" ON public.membership_applications FOR SELECT TO authenticated USING (((SELECT auth.uid()) = user_id) OR (SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Applicants can submit their own application" ON public.membership_applications;
CREATE POLICY "Applicants can submit their own application" ON public.membership_applications FOR INSERT TO authenticated WITH CHECK (((SELECT auth.uid()) = user_id) AND (lower(email) = lower(COALESCE((auth.jwt() ->> 'email'::text), ''::text))) AND (status = 'approved'::text) AND (reviewed_by IS NULL) AND (reviewed_at IS NULL) AND (admin_notes IS NULL));
DROP POLICY IF EXISTS "Staff delete membership applications" ON public.membership_applications;
CREATE POLICY "Staff delete membership applications" ON public.membership_applications FOR DELETE TO authenticated USING ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff manage membership applications" ON public.membership_applications;
CREATE POLICY "Staff manage membership applications" ON public.membership_applications FOR UPDATE TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- ministries
DROP POLICY IF EXISTS "Published ministries are public" ON public.ministries;
CREATE POLICY "Published ministries are public" ON public.ministries FOR SELECT TO anon, authenticated USING (is_published OR (SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff delete ministries" ON public.ministries;
CREATE POLICY "Staff delete ministries" ON public.ministries FOR DELETE TO authenticated USING ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff insert ministries" ON public.ministries;
CREATE POLICY "Staff insert ministries" ON public.ministries FOR INSERT TO authenticated WITH CHECK ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff update ministries" ON public.ministries;
CREATE POLICY "Staff update ministries" ON public.ministries FOR UPDATE TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- prayer_requests
DROP POLICY IF EXISTS "Members submit prayer requests" ON public.prayer_requests;
CREATE POLICY "Members submit prayer requests" ON public.prayer_requests FOR INSERT TO authenticated WITH CHECK ((user_id = (SELECT auth.uid())) OR user_id IS NULL);
DROP POLICY IF EXISTS "Owners and staff read prayer requests" ON public.prayer_requests;
CREATE POLICY "Owners and staff read prayer requests" ON public.prayer_requests FOR SELECT TO authenticated USING ((user_id = (SELECT auth.uid())) OR (SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff update prayer requests" ON public.prayer_requests;
CREATE POLICY "Staff update prayer requests" ON public.prayer_requests FOR UPDATE TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- products
DROP POLICY IF EXISTS "Published products are public" ON public.products;
CREATE POLICY "Published products are public" ON public.products FOR SELECT TO anon, authenticated USING (is_published OR (SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff manage products" ON public.products;
CREATE POLICY "Staff manage products" ON public.products FOR ALL TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- profiles
DROP POLICY IF EXISTS "Members insert own profile" ON public.profiles;
CREATE POLICY "Members insert own profile" ON public.profiles FOR INSERT TO authenticated WITH CHECK (id = (SELECT auth.uid()));
DROP POLICY IF EXISTS "Members update own profile" ON public.profiles;
CREATE POLICY "Members update own profile" ON public.profiles FOR UPDATE TO authenticated USING (id = (SELECT auth.uid())) WITH CHECK (id = (SELECT auth.uid()));
DROP POLICY IF EXISTS "Profiles readable by owner or staff" ON public.profiles;
CREATE POLICY "Profiles readable by owner or staff" ON public.profiles FOR SELECT TO authenticated USING ((id = (SELECT auth.uid())) OR (SELECT public.twea_is_staff()));

-- sermons
DROP POLICY IF EXISTS "Published sermons are public" ON public.sermons;
CREATE POLICY "Published sermons are public" ON public.sermons FOR SELECT TO anon, authenticated USING (is_published OR (SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff delete sermons" ON public.sermons;
CREATE POLICY "Staff delete sermons" ON public.sermons FOR DELETE TO authenticated USING ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff insert sermons" ON public.sermons;
CREATE POLICY "Staff insert sermons" ON public.sermons FOR INSERT TO authenticated WITH CHECK ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff update sermons" ON public.sermons;
CREATE POLICY "Staff update sermons" ON public.sermons FOR UPDATE TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- site_settings
DROP POLICY IF EXISTS "Public read site settings" ON public.site_settings;
CREATE POLICY "Public read site settings" ON public.site_settings FOR SELECT TO anon, authenticated USING (true);
DROP POLICY IF EXISTS "Admins insert site settings" ON public.site_settings;
CREATE POLICY "Admins insert site settings" ON public.site_settings FOR INSERT TO authenticated WITH CHECK ((SELECT public.twea_is_admin()));
DROP POLICY IF EXISTS "Admins update site settings" ON public.site_settings;
CREATE POLICY "Admins update site settings" ON public.site_settings FOR UPDATE TO authenticated USING ((SELECT public.twea_is_admin())) WITH CHECK ((SELECT public.twea_is_admin()));
DROP POLICY IF EXISTS "Admins delete site settings" ON public.site_settings;
CREATE POLICY "Admins delete site settings" ON public.site_settings FOR DELETE TO authenticated USING ((SELECT public.twea_is_admin()));

-- store_orders
DROP POLICY IF EXISTS "Customers create orders" ON public.store_orders;
CREATE POLICY "Customers create orders" ON public.store_orders FOR INSERT TO anon, authenticated WITH CHECK ((user_id IS NULL) OR (user_id = (SELECT auth.uid())));
DROP POLICY IF EXISTS "Customers read own orders or staff" ON public.store_orders;
CREATE POLICY "Customers read own orders or staff" ON public.store_orders FOR SELECT TO authenticated USING ((user_id = (SELECT auth.uid())) OR (SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff delete orders" ON public.store_orders;
CREATE POLICY "Staff delete orders" ON public.store_orders FOR DELETE TO authenticated USING ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff update orders" ON public.store_orders;
CREATE POLICY "Staff update orders" ON public.store_orders FOR UPDATE TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- store_order_items
DROP POLICY IF EXISTS "Customers add items to own orders" ON public.store_order_items;
CREATE POLICY "Customers add items to own orders" ON public.store_order_items FOR INSERT TO anon, authenticated WITH CHECK (EXISTS (SELECT 1 FROM public.store_orders o WHERE o.id = store_order_items.order_id AND (o.user_id IS NULL OR o.user_id = (SELECT auth.uid()))));
DROP POLICY IF EXISTS "Customers read own order items or staff" ON public.store_order_items;
CREATE POLICY "Customers read own order items or staff" ON public.store_order_items FOR SELECT TO authenticated USING (EXISTS (SELECT 1 FROM public.store_orders o WHERE o.id = store_order_items.order_id AND (o.user_id = (SELECT auth.uid()) OR (SELECT public.twea_is_staff()))));
DROP POLICY IF EXISTS "Staff manage order items" ON public.store_order_items;
CREATE POLICY "Staff manage order items" ON public.store_order_items FOR ALL TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- sunday_school_lessons
DROP POLICY IF EXISTS "Published Sunday school lessons are public" ON public.sunday_school_lessons;
CREATE POLICY "Published Sunday school lessons are public" ON public.sunday_school_lessons FOR SELECT TO anon, authenticated USING (is_published OR (SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff delete Sunday school lessons" ON public.sunday_school_lessons;
CREATE POLICY "Staff delete Sunday school lessons" ON public.sunday_school_lessons FOR DELETE TO authenticated USING ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff insert Sunday school lessons" ON public.sunday_school_lessons;
CREATE POLICY "Staff insert Sunday school lessons" ON public.sunday_school_lessons FOR INSERT TO authenticated WITH CHECK ((SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff update Sunday school lessons" ON public.sunday_school_lessons;
CREATE POLICY "Staff update Sunday school lessons" ON public.sunday_school_lessons FOR UPDATE TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

-- testimonies
DROP POLICY IF EXISTS "Members submit testimonies" ON public.testimonies;
CREATE POLICY "Members submit testimonies" ON public.testimonies FOR INSERT TO authenticated WITH CHECK ((user_id = (SELECT auth.uid())) OR user_id IS NULL);
DROP POLICY IF EXISTS "Published testimonies public" ON public.testimonies;
CREATE POLICY "Published testimonies public" ON public.testimonies FOR SELECT TO anon, authenticated USING (is_published OR (user_id = (SELECT auth.uid())) OR (SELECT public.twea_is_staff()));
DROP POLICY IF EXISTS "Staff manage testimonies" ON public.testimonies;
CREATE POLICY "Staff manage testimonies" ON public.testimonies FOR UPDATE TO authenticated USING ((SELECT public.twea_is_staff())) WITH CHECK ((SELECT public.twea_is_staff()));

COMMIT;
