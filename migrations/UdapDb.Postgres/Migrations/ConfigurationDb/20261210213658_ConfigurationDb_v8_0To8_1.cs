using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace UdapDb.Postgres.Migrations.ConfigurationDb
{
    /// <inheritdoc />
    public partial class ConfigurationDb_v8_0To8_1 : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "max_private_key_jwt_lifetime",
                schema: "udap",
                table: "clients",
                type: "integer",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "max_private_key_jwt_lifetime",
                schema: "udap",
                table: "clients");
        }
    }
}
