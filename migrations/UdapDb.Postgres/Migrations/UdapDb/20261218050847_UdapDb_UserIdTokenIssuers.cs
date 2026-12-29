using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace UdapDb.Postgres.Migrations.UdapDb
{
    /// <inheritdoc />
    public partial class UdapDb_UserIdTokenIssuers : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "udap_user_id_token_issuers",
                schema: "udap",
                columns: table => new
                {
                    id = table.Column<int>(type: "integer", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    issuer = table.Column<string>(type: "character varying(400)", maxLength: 400, nullable: false),
                    name = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    jwks_uri = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    audiences = table.Column<string>(type: "character varying(4000)", maxLength: 4000, nullable: true),
                    enabled = table.Column<bool>(type: "boolean", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_udap_user_id_token_issuers", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_udap_user_id_token_issuers_issuer",
                schema: "udap",
                table: "udap_user_id_token_issuers",
                column: "issuer",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "udap_user_id_token_issuers",
                schema: "udap");
        }
    }
}
