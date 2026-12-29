#See https://aka.ms/containerfastmode to understand how Visual Studio uses this Dockerfile to build your images for faster debugging.

# Ubuntu 26.04, not the default image (24.04): post-quantum keys (ML-DSA, ML-KEM, SLH-DSA) need OpenSSL 3.5,
# and 24.04 has 3.0.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-resolute AS base
WORKDIR /app
EXPOSE 8080
EXPOSE 443
COPY SureFhirLabs_CA.cer /etc/ssl/certs
#Troubleshoot proxy traffic to Touchstone
COPY ngnix-proxy-TestCA.cer /etc/ssl/certs
RUN update-ca-certificates

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY ["nuget.config", "."]
COPY ["Udap.Auth.Server.csproj", "."]
RUN dotnet restore "Udap.Auth.Server.csproj"
COPY . . 

ENV GCPDeploy=true
RUN dotnet build "Udap.Auth.Server.csproj" -c Release -o /app/build

FROM build AS publish 
RUN dotnet publish "Udap.Auth.Server.csproj" -c Release -o /app/publish /p:UseAppHost=false

FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .

ENTRYPOINT ["dotnet", "Udap.Auth.Server.dll"]