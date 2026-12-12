using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityServerDb.Migrations.PersistedGrantDb
{
    /// <inheritdoc />
    public partial class PersistedGrantDb_v8_0To8_1 : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "Version",
                table: "ServerSideSessions",
                type: "int",
                nullable: false,
                defaultValue: 1);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "Version",
                table: "ServerSideSessions");
        }
    }
}
