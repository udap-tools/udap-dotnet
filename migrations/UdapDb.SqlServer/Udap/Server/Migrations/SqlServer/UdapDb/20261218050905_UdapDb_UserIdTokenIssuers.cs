using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Udap.Server.Migrations.SqlServer.UdapDb
{
    /// <inheritdoc />
    public partial class UdapDb_UserIdTokenIssuers : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "UdapUserIdTokenIssuers",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Issuer = table.Column<string>(type: "nvarchar(400)", maxLength: 400, nullable: false),
                    Name = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    JwksUri = table.Column<string>(type: "nvarchar(2000)", maxLength: 2000, nullable: true),
                    Audiences = table.Column<string>(type: "nvarchar(4000)", maxLength: 4000, nullable: true),
                    Enabled = table.Column<bool>(type: "bit", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_UdapUserIdTokenIssuers", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_UdapUserIdTokenIssuers_Issuer",
                table: "UdapUserIdTokenIssuers",
                column: "Issuer",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "UdapUserIdTokenIssuers");
        }
    }
}
