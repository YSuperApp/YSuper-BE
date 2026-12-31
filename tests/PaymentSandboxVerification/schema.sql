-- REVIEW-ONLY fixture schema, never a release migration. Only disposable CI PostgreSQL.
CREATE SCHEMA payment_sandbox;
CREATE TABLE payment_sandbox.accounts (
 id uuid PRIMARY KEY, owner uuid UNIQUE, balance bigint NOT NULL DEFAULT 0,
 CONSTRAINT wallet_not_overdrawn CHECK(owner IS NULL OR balance>=0),
 CONSTRAINT clearing_only CHECK(owner IS NOT NULL OR id='72000000-0000-0000-0000-000000000001'::uuid)
);
CREATE TABLE payment_sandbox.intents (
 id uuid PRIMARY KEY, owner uuid NOT NULL REFERENCES payment_sandbox.accounts(owner),
 trip uuid NOT NULL UNIQUE, amount bigint NOT NULL CHECK(amount BETWEEN 1 AND 100000000),
 status text NOT NULL DEFAULT 'pending' CHECK(status IN('pending','unknown','paid','failed','cancelled','partial_refund','refunded')),
 refunded bigint NOT NULL DEFAULT 0 CHECK(refunded>=0 AND refunded<=amount)
);
-- A transfer is a double-entry pair: credit destination, debit source for exactly the same integer VND amount.
CREATE TABLE payment_sandbox.transfers (
 operation uuid PRIMARY KEY, intent uuid REFERENCES payment_sandbox.intents(id),
 debit uuid NOT NULL REFERENCES payment_sandbox.accounts(id), credit uuid NOT NULL REFERENCES payment_sandbox.accounts(id),
 amount bigint NOT NULL CHECK(amount BETWEEN 1 AND 100000000),
 kind text NOT NULL CHECK(kind IN('fixture_credit','capture','refund')), actor uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), CHECK(debit<>credit),
 CHECK((kind='fixture_credit' AND intent IS NULL) OR (kind<>'fixture_credit' AND intent IS NOT NULL))
);
CREATE UNIQUE INDEX one_capture ON payment_sandbox.transfers(intent) WHERE kind='capture';
CREATE TABLE payment_sandbox.receipts (
 event uuid PRIMARY KEY, intent uuid NOT NULL REFERENCES payment_sandbox.intents(id),
 amount bigint NOT NULL, outcome text NOT NULL CHECK(outcome IN('captured','declined','unknown'))
);
CREATE FUNCTION payment_sandbox.immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'immutable sandbox journal'; END $$;
CREATE TRIGGER immutable_transfers BEFORE UPDATE OR DELETE ON payment_sandbox.transfers
 FOR EACH ROW EXECUTE FUNCTION payment_sandbox.immutable();
CREATE TRIGGER immutable_receipts BEFORE UPDATE OR DELETE ON payment_sandbox.receipts
 FOR EACH ROW EXECUTE FUNCTION payment_sandbox.immutable();

-- All functions run as caller, no SECURITY DEFINER, no role/permissions changed.
CREATE FUNCTION payment_sandbox.move(p_op uuid,p_intent uuid,p_from uuid,p_to uuid,p_amount bigint,p_kind text,p_actor uuid)
 RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
 IF p_amount NOT BETWEEN 1 AND 100000000 OR p_from=p_to OR p_op='00000000-0000-0000-0000-000000000000' OR p_actor='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
 PERFORM id FROM payment_sandbox.accounts WHERE id IN(p_from,p_to) ORDER BY id FOR UPDATE;
 IF (SELECT count(*) FROM payment_sandbox.accounts WHERE id IN(p_from,p_to))<>2 THEN RETURN false; END IF;
 UPDATE payment_sandbox.accounts SET balance=balance-p_amount WHERE id=p_from AND (owner IS NULL OR balance>=p_amount);
 IF NOT FOUND THEN RETURN false; END IF;
 UPDATE payment_sandbox.accounts SET balance=balance+p_amount WHERE id=p_to;
 INSERT INTO payment_sandbox.transfers(operation,intent,debit,credit,amount,kind,actor) VALUES(p_op,p_intent,p_from,p_to,p_amount,p_kind,p_actor);
 RETURN true;
END $$;

CREATE FUNCTION payment_sandbox.create_intent(p_id uuid,p_owner uuid,p_trip uuid,p_amount bigint)
 RETURNS text LANGUAGE plpgsql AS $$
DECLARE i payment_sandbox.intents%ROWTYPE;
BEGIN
 IF p_id='00000000-0000-0000-0000-000000000000' OR p_owner='00000000-0000-0000-0000-000000000000' OR
    p_trip='00000000-0000-0000-0000-000000000000' OR p_amount NOT BETWEEN 1 AND 100000000 OR
    NOT EXISTS(SELECT 1 FROM payment_sandbox.accounts WHERE owner=p_owner) THEN RETURN 'denied'; END IF;
 INSERT INTO payment_sandbox.intents(id,owner,trip,amount) VALUES(p_id,p_owner,p_trip,p_amount) ON CONFLICT DO NOTHING;
 SELECT * INTO i FROM payment_sandbox.intents WHERE trip=p_trip;
 IF NOT FOUND OR i.id<>p_id OR i.owner<>p_owner OR i.amount<>p_amount THEN RETURN 'conflict'; END IF;
 RETURN i.status;
END $$;

CREATE FUNCTION payment_sandbox.settle(p_event uuid,p_id uuid,p_amount bigint,p_outcome text)
 RETURNS text LANGUAGE plpgsql AS $$
DECLARE i payment_sandbox.intents%ROWTYPE; r payment_sandbox.receipts%ROWTYPE; owner_account uuid; result text;
BEGIN
 IF p_event='00000000-0000-0000-0000-000000000000' OR p_outcome NOT IN('captured','declined','unknown') THEN RETURN 'denied'; END IF;
 SELECT * INTO i FROM payment_sandbox.intents WHERE id=p_id FOR UPDATE;
 IF NOT FOUND OR i.amount<>p_amount THEN RETURN 'denied'; END IF;
 INSERT INTO payment_sandbox.receipts(event,intent,amount,outcome) VALUES(p_event,p_id,p_amount,p_outcome) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN
   SELECT * INTO r FROM payment_sandbox.receipts WHERE event=p_event;
   IF r.intent<>p_id OR r.amount<>p_amount OR r.outcome<>p_outcome THEN RETURN 'conflict'; END IF;
   RETURN i.status;
 END IF;
 IF i.status NOT IN('pending','unknown') THEN
   -- Later outcomes cannot silently turn a cancelled/failed intent into paid.
   IF p_outcome='captured' AND i.status IN('failed','cancelled') THEN RETURN 'review'; END IF;
   RETURN i.status;
 END IF;
 IF p_outcome='unknown' THEN result:='unknown';
 ELSIF p_outcome='declined' THEN result:='failed';
 ELSE
   SELECT id INTO owner_account FROM payment_sandbox.accounts WHERE owner=i.owner;
   IF payment_sandbox.move(p_event,p_id,owner_account,'72000000-0000-0000-0000-000000000001',p_amount,'capture',i.owner) THEN result:='paid';
   ELSE result:='failed'; END IF;
 END IF;
 UPDATE payment_sandbox.intents SET status=result WHERE id=p_id;
 RETURN result;
END $$;

CREATE FUNCTION payment_sandbox.refund(p_id uuid,p_owner uuid,p_op uuid,p_amount bigint,p_actor uuid)
 RETURNS text LANGUAGE plpgsql AS $$
DECLARE i payment_sandbox.intents%ROWTYPE; old payment_sandbox.transfers%ROWTYPE; owner_account uuid; result text;
BEGIN
 SELECT * INTO i FROM payment_sandbox.intents WHERE id=p_id AND owner=p_owner FOR UPDATE;
 IF NOT FOUND OR p_amount NOT BETWEEN 1 AND 100000000 OR p_actor='00000000-0000-0000-0000-000000000000' OR p_op='00000000-0000-0000-0000-000000000000' THEN RETURN 'denied'; END IF;
 SELECT * INTO old FROM payment_sandbox.transfers WHERE operation=p_op;
 IF FOUND THEN
   IF old.intent=p_id AND old.amount=p_amount AND old.kind='refund' AND old.actor=p_actor THEN RETURN i.status; ELSE RETURN 'conflict'; END IF;
 END IF;
 IF i.status NOT IN('paid','partial_refund') OR p_amount>i.amount-i.refunded THEN RETURN 'denied'; END IF;
 SELECT id INTO owner_account FROM payment_sandbox.accounts WHERE owner=i.owner;
 IF NOT payment_sandbox.move(p_op,p_id,'72000000-0000-0000-0000-000000000001',owner_account,p_amount,'refund',p_actor) THEN RETURN 'denied'; END IF;
 result:=CASE WHEN i.refunded+p_amount=i.amount THEN 'refunded' ELSE 'partial_refund' END;
 UPDATE payment_sandbox.intents SET refunded=refunded+p_amount,status=result WHERE id=p_id;
 RETURN result;
END $$;
CREATE FUNCTION payment_sandbox.cancel_intent(p_id uuid,p_owner uuid)
 RETURNS text LANGUAGE plpgsql AS $$
DECLARE state text;
BEGIN
 SELECT status INTO state FROM payment_sandbox.intents WHERE id=p_id AND owner=p_owner FOR UPDATE;
 IF NOT FOUND THEN RETURN 'denied'; END IF;
 IF state='cancelled' THEN RETURN state; END IF;
 IF state<>'pending' THEN RETURN 'review'; END IF;
 UPDATE payment_sandbox.intents SET status='cancelled' WHERE id=p_id;
 RETURN 'cancelled';
END $$;
CREATE VIEW payment_sandbox.balance_drift AS
 SELECT a.id, a.balance-coalesce((SELECT sum(t.amount) FROM payment_sandbox.transfers t WHERE t.credit=a.id),0)
 +coalesce((SELECT sum(t.amount) FROM payment_sandbox.transfers t WHERE t.debit=a.id),0) AS drift
 FROM payment_sandbox.accounts a;
CREATE VIEW payment_sandbox.intent_drift AS
 SELECT i.id, (CASE WHEN i.status IN ('paid','partial_refund','refunded') THEN i.amount ELSE 0 END)
 -coalesce((SELECT sum(t.amount) FROM payment_sandbox.transfers t WHERE t.intent=i.id AND kind='capture'),0) AS capture_drift,
 i.refunded-coalesce((SELECT sum(t.amount) FROM payment_sandbox.transfers t WHERE t.intent=i.id AND kind='refund'),0) AS refund_drift
 FROM payment_sandbox.intents i;
