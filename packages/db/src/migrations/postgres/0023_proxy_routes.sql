CREATE TABLE "proxy_routes" (
	"name" text PRIMARY KEY NOT NULL,
	"definition" text NOT NULL,
	"digest" text NOT NULL,
	"saved_by" text NOT NULL,
	"saved_at" timestamp (3) with time zone NOT NULL,
	"mac" "bytea" DEFAULT '\x'::bytea NOT NULL,
	CONSTRAINT "proxy_routes_name" CHECK ("proxy_routes"."name" ~ '^[a-z][a-z0-9-]{0,31}$'),
	CONSTRAINT "proxy_routes_definition" CHECK (octet_length("proxy_routes"."definition") <= 8192),
	CONSTRAINT "proxy_routes_digest" CHECK ("proxy_routes"."digest" ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "proxy_routes_mac" CHECK (octet_length("proxy_routes"."mac") IN (0, 36))
);

--> statement-breakpoint
GRANT SELECT ON proxy_routes TO coffre_app, coffre_backup;
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE, DELETE ON proxy_routes TO coffre_vault;
