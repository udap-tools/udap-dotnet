using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace UdapDb.Postgres.Migrations.UdapDb
{
    /// <inheritdoc />
    public partial class UdapDb_UserIdTokenIssuerAcr : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "authentication_context_classes",
                schema: "udap",
                table: "udap_user_id_token_issuers",
                type: "character varying(4000)",
                maxLength: 4000,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "authentication_context_classes",
                schema: "udap",
                table: "udap_user_id_token_issuers");
        }
    }
}
