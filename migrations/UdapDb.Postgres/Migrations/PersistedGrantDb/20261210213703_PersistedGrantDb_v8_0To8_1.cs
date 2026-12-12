using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace UdapDb.Postgres.Migrations.PersistedGrantDb
{
    /// <inheritdoc />
    public partial class PersistedGrantDb_v8_0To8_1 : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "version",
                schema: "udap",
                table: "server_side_sessions",
                type: "integer",
                nullable: false,
                defaultValue: 1);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "version",
                schema: "udap",
                table: "server_side_sessions");
        }
    }
}
