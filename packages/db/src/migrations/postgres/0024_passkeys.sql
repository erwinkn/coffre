CREATE TABLE "passkeys" (
	"id" uuid PRIMARY KEY NOT NULL,
	"principal" text NOT NULL,
	"generation" integer NOT NULL,
	"credential_id" "bytea" NOT NULL,
	"public_key" "bytea" NOT NULL,
	"algorithm" integer NOT NULL,
	"name" text NOT NULL,
	"created_at" timestamp (3) with time zone NOT NULL,
	"created_by" text NOT NULL,
	"last_touched_at" timestamp (3) with time zone,
	"removed_at" timestamp (3) with time zone,
	"removed_by" text,
	"mac" "bytea" DEFAULT '\x'::bytea NOT NULL,
	CONSTRAINT "passkeys_credential_id_unique" UNIQUE("credential_id"),
	CONSTRAINT "passkeys_credential_length" CHECK (octet_length("passkeys"."credential_id") BETWEEN 16 AND 1023),
	CONSTRAINT "passkeys_key_length" CHECK (octet_length("passkeys"."public_key") BETWEEN 1 AND 600),
	CONSTRAINT "passkeys_algorithm" CHECK ("passkeys"."algorithm" IN (-8, -7, -257)),
	CONSTRAINT "passkeys_name" CHECK (char_length("passkeys"."name") BETWEEN 1 AND 64),
	CONSTRAINT "passkeys_removed" CHECK (("passkeys"."removed_at" IS NULL) = ("passkeys"."removed_by" IS NULL)),
	CONSTRAINT "passkeys_mac" CHECK (octet_length("passkeys"."mac") IN (0, 36))
);
--> statement-breakpoint
ALTER TABLE "credentials" ADD COLUMN "confirmed_at" timestamp (3) with time zone;--> statement-breakpoint
ALTER TABLE "principals" ADD COLUMN "passkeys" integer;--> statement-breakpoint
ALTER TABLE "principals" ADD COLUMN "passkeys_reset_at" timestamp (3) with time zone;--> statement-breakpoint
ALTER TABLE "passkeys" ADD CONSTRAINT "passkeys_principal_principals_id_fk" FOREIGN KEY ("principal") REFERENCES "public"."principals"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "passkeys_principal_live_idx" ON "passkeys" USING btree ("principal","generation") WHERE "passkeys"."removed_at" IS NULL;--> statement-breakpoint
ALTER TABLE "credentials" ADD CONSTRAINT "credentials_confirmed_check" CHECK ("credentials"."confirmed_at" IS NULL OR "credentials"."kind" = 'browser');--> statement-breakpoint
ALTER TABLE "principals" ADD CONSTRAINT "principals_passkeys_check" CHECK ("principals"."passkeys" IS NULL OR "principals"."passkeys" BETWEEN 1 AND 10);
--> statement-breakpoint
GRANT SELECT ON passkeys TO coffre_app, coffre_backup;
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE ON passkeys TO coffre_vault;
