CREATE DATABASE IF NOT EXISTS cooptrack
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE cooptrack;

CREATE TABLE IF NOT EXISTS farmers (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  member_no VARCHAR(16) NOT NULL,
  full_name VARCHAR(120) NOT NULL,
  phone VARCHAR(16) NOT NULL,
  sector VARCHAR(40) NOT NULL,
  village VARCHAR(40) NOT NULL,
  registered_on DATE NOT NULL DEFAULT (CURRENT_DATE),
  active BOOLEAN NOT NULL DEFAULT TRUE,
  approval_status ENUM('pending', 'approved', 'rejected') NOT NULL DEFAULT 'approved',
  password_salt CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  password_hash CHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_farmers_member_no (member_no),
  KEY idx_farmers_active_member (active, member_no),
  KEY idx_farmers_approval_status (approval_status)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS daily_prices (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  crop VARCHAR(40) NOT NULL,
  price_per_kg DECIMAL(12, 2) NOT NULL,
  effective_date DATE NOT NULL,
  set_by VARCHAR(80) NOT NULL,
  notes VARCHAR(255) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_daily_prices_crop_date (crop, effective_date),
  KEY idx_daily_prices_effective_date (effective_date),
  CONSTRAINT chk_daily_prices_positive CHECK (price_per_kg > 0)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS deliveries (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  farmer_id BIGINT UNSIGNED NOT NULL,
  price_id BIGINT UNSIGNED NOT NULL,
  weight_kg DECIMAL(10, 2) NOT NULL,
  price_per_kg DECIMAL(12, 2) NOT NULL,
  amount_rwf DECIMAL(14, 2) NOT NULL,
  delivered_on DATE NOT NULL,
  recorded_by VARCHAR(80) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_deliveries_farmer_date (farmer_id, delivered_on, id),
  KEY idx_deliveries_price_id (price_id),
  CONSTRAINT fk_deliveries_farmer
    FOREIGN KEY (farmer_id) REFERENCES farmers (id)
    ON UPDATE CASCADE ON DELETE RESTRICT,
  CONSTRAINT fk_deliveries_price
    FOREIGN KEY (price_id) REFERENCES daily_prices (id)
    ON UPDATE CASCADE ON DELETE RESTRICT,
  CONSTRAINT chk_deliveries_positive_weight CHECK (weight_kg > 0),
  CONSTRAINT chk_deliveries_positive_price CHECK (price_per_kg > 0),
  CONSTRAINT chk_deliveries_nonnegative_amount CHECK (amount_rwf >= 0)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_log (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  entity_type ENUM('farmer', 'daily_price') NOT NULL,
  entity_id BIGINT UNSIGNED NOT NULL,
  action ENUM('INSERT', 'UPDATE', 'DELETE') NOT NULL,
  changed_by VARCHAR(320) NOT NULL,
  old_values JSON NULL,
  new_values JSON NULL,
  changed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_audit_entity_time (entity_type, entity_id, changed_at),
  KEY idx_audit_time (changed_at)
) ENGINE=InnoDB;

DROP PROCEDURE IF EXISTS cooptrack_add_farmer_account_columns;
DELIMITER $$
CREATE PROCEDURE cooptrack_add_farmer_account_columns()
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'farmers'
      AND column_name = 'approval_status'
  ) THEN
    ALTER TABLE farmers
      ADD COLUMN approval_status
        ENUM('pending', 'approved', 'rejected') NOT NULL DEFAULT 'approved';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'farmers'
      AND column_name = 'password_salt'
  ) THEN
    ALTER TABLE farmers
      ADD COLUMN password_salt CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'farmers'
      AND column_name = 'password_hash'
  ) THEN
    ALTER TABLE farmers
      ADD COLUMN password_hash CHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL;
  END IF;
END$$
DELIMITER ;
CALL cooptrack_add_farmer_account_columns();
DROP PROCEDURE cooptrack_add_farmer_account_columns;

DROP TRIGGER IF EXISTS trg_farmers_audit_insert;
DROP TRIGGER IF EXISTS trg_farmers_audit_update;
DROP TRIGGER IF EXISTS trg_farmers_audit_delete;
DROP TRIGGER IF EXISTS trg_daily_prices_audit_insert;
DROP TRIGGER IF EXISTS trg_daily_prices_audit_update;
DROP TRIGGER IF EXISTS trg_daily_prices_audit_delete;

DELIMITER $$
CREATE TRIGGER trg_farmers_audit_insert
AFTER INSERT ON farmers FOR EACH ROW
BEGIN
  INSERT INTO audit_log
    (entity_type, entity_id, action, changed_by, new_values)
  VALUES (
    'farmer', NEW.id, 'INSERT', USER(),
    JSON_OBJECT(
      'member_no', NEW.member_no,
      'full_name', NEW.full_name,
      'phone', NEW.phone,
      'sector', NEW.sector,
      'village', NEW.village,
      'active', NEW.active,
      'approval_status', NEW.approval_status
    )
  );
END$$

CREATE TRIGGER trg_farmers_audit_update
AFTER UPDATE ON farmers FOR EACH ROW
BEGIN
  INSERT INTO audit_log
    (entity_type, entity_id, action, changed_by, old_values, new_values)
  VALUES (
    'farmer', NEW.id, 'UPDATE', USER(),
    JSON_OBJECT(
      'member_no', OLD.member_no,
      'full_name', OLD.full_name,
      'phone', OLD.phone,
      'sector', OLD.sector,
      'village', OLD.village,
      'active', OLD.active,
      'approval_status', OLD.approval_status
    ),
    JSON_OBJECT(
      'member_no', NEW.member_no,
      'full_name', NEW.full_name,
      'phone', NEW.phone,
      'sector', NEW.sector,
      'village', NEW.village,
      'active', NEW.active,
      'approval_status', NEW.approval_status
    )
  );
END$$

CREATE TRIGGER trg_farmers_audit_delete
AFTER DELETE ON farmers FOR EACH ROW
BEGIN
  INSERT INTO audit_log
    (entity_type, entity_id, action, changed_by, old_values)
  VALUES (
    'farmer', OLD.id, 'DELETE', USER(),
    JSON_OBJECT(
      'member_no', OLD.member_no,
      'full_name', OLD.full_name,
      'phone', OLD.phone,
      'sector', OLD.sector,
      'village', OLD.village,
      'active', OLD.active,
      'approval_status', OLD.approval_status
    )
  );
END$$

CREATE TRIGGER trg_daily_prices_audit_insert
AFTER INSERT ON daily_prices FOR EACH ROW
BEGIN
  INSERT INTO audit_log
    (entity_type, entity_id, action, changed_by, new_values)
  VALUES (
    'daily_price', NEW.id, 'INSERT', USER(),
    JSON_OBJECT(
      'crop', NEW.crop,
      'price_per_kg', NEW.price_per_kg,
      'effective_date', NEW.effective_date,
      'set_by', NEW.set_by,
      'notes', NEW.notes
    )
  );
END$$

CREATE TRIGGER trg_daily_prices_audit_update
AFTER UPDATE ON daily_prices FOR EACH ROW
BEGIN
  INSERT INTO audit_log
    (entity_type, entity_id, action, changed_by, old_values, new_values)
  VALUES (
    'daily_price', NEW.id, 'UPDATE', USER(),
    JSON_OBJECT(
      'crop', OLD.crop,
      'price_per_kg', OLD.price_per_kg,
      'effective_date', OLD.effective_date,
      'set_by', OLD.set_by,
      'notes', OLD.notes
    ),
    JSON_OBJECT(
      'crop', NEW.crop,
      'price_per_kg', NEW.price_per_kg,
      'effective_date', NEW.effective_date,
      'set_by', NEW.set_by,
      'notes', NEW.notes
    )
  );
END$$

CREATE TRIGGER trg_daily_prices_audit_delete
AFTER DELETE ON daily_prices FOR EACH ROW
BEGIN
  INSERT INTO audit_log
    (entity_type, entity_id, action, changed_by, old_values)
  VALUES (
    'daily_price', OLD.id, 'DELETE', USER(),
    JSON_OBJECT(
      'crop', OLD.crop,
      'price_per_kg', OLD.price_per_kg,
      'effective_date', OLD.effective_date,
      'set_by', OLD.set_by,
      'notes', OLD.notes
    )
  );
END$$
DELIMITER ;

INSERT IGNORE INTO farmers
  (member_no, full_name, phone, sector, village)
VALUES
  ('MPGC-001', 'Aline Mukamana', '0788000001', 'Kinigi', 'Kaguhu'),
  ('MPGC-002', 'Jean Claude Niyonsaba', '0788000002', 'Muhoza', 'Mpenge'),
  ('MPGC-003', 'Beata Uwimana', '0788000003', 'Cyuve', 'Rwebeya'),
  ('MPGC-004', 'Eric Habimana', '0788000004', 'Gacaca', 'Buramira'),
  ('MPGC-005', 'Diane Nyirabazungu', '0788000005', 'Shingiro', 'Muko'),
  ('MPGC-006', 'Samuel Nkurunziza', '0788000006', 'Kinigi', 'Bisoke');

INSERT IGNORE INTO daily_prices
  (crop, price_per_kg, effective_date, set_by, notes)
VALUES
  ('Irish potato', 350.00, CURRENT_DATE, 'CoopTrack setup', 'Opening daily price'),
  ('maize', 500.00, CURRENT_DATE, 'CoopTrack setup', 'Opening daily price'),
  ('coffee', 1200.00, CURRENT_DATE, 'CoopTrack setup', 'Opening daily price');

INSERT INTO deliveries
  (farmer_id, price_id, weight_kg, price_per_kg, amount_rwf,
   delivered_on, recorded_by)
SELECT f.id, p.id, 150.00, p.price_per_kg,
       ROUND(150.00 * p.price_per_kg, 2), CURRENT_DATE, 'CoopTrack setup'
FROM farmers AS f
JOIN daily_prices AS p
  ON p.crop = 'Irish potato' AND p.effective_date = CURRENT_DATE
WHERE f.member_no = 'MPGC-001'
  AND NOT EXISTS (
    SELECT 1
    FROM deliveries AS d
    WHERE d.farmer_id = f.id
      AND d.price_id = p.id
      AND d.recorded_by = 'CoopTrack setup'
  );
