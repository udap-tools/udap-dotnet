using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Udap.Server.Migrations.SqlServer.UdapDb
{
    /// <inheritdoc />
    public partial class UdapDb_UserIdTokenIssuerAcr : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "AuthenticationContextClasses",
                table: "UdapUserIdTokenIssuers",
                type: "nvarchar(4000)",
                maxLength: 4000,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "AuthenticationContextClasses",
                table: "UdapUserIdTokenIssuers");
        }
    }
}
