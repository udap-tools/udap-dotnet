# With GCPDeploy=true the project restores the Udap.* libraries from nuget.org instead of the projects in this
# repository. The build context is the examples folder, one up from here, because the pages are the sibling
# project Udap.Auth.Server.Admin.UI:
#   docker build -t udap-auth-admin --file Udap.Auth.Server.Admin/Dockerfile .     (run in examples)
# examples/.dockerignore keeps every other example out of the context.

# Ubuntu 26.04, not the default image (24.04): post-quantum keys (ML-DSA, ML-KEM, SLH-DSA) need OpenSSL 3.5,
# and 24.04 has 3.0.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-resolute AS base
WORKDIR /app
EXPOSE 8080

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
ENV GCPDeploy=true

COPY ["Udap.Auth.Server.Admin/Udap.Auth.Server.Admin.csproj", "Udap.Auth.Server.Admin/"]
COPY ["Udap.Auth.Server.Admin.UI/Udap.Auth.Server.Admin.UI.csproj", "Udap.Auth.Server.Admin.UI/"]
RUN dotnet restore "Udap.Auth.Server.Admin/Udap.Auth.Server.Admin.csproj"
COPY ["Udap.Auth.Server.Admin/", "Udap.Auth.Server.Admin/"]
COPY ["Udap.Auth.Server.Admin.UI/", "Udap.Auth.Server.Admin.UI/"]
WORKDIR /src/Udap.Auth.Server.Admin

RUN dotnet build "Udap.Auth.Server.Admin.csproj" -c Release -o /app/build

FROM build AS publish
RUN dotnet publish "Udap.Auth.Server.Admin.csproj" -c Release -o /app/publish /p:UseAppHost=false

FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .
ENV ASPNETCORE_URLS=http://*:8080

ENTRYPOINT ["dotnet", "Udap.Auth.Server.Admin.dll"]
