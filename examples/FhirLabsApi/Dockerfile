#See https://aka.ms/containerfastmode to understand how Visual Studio uses this Dockerfile to build your images for faster debugging.

# Ubuntu 26.04, not the default image (24.04): post-quantum keys (ML-DSA, ML-KEM, SLH-DSA) need OpenSSL 3.5,
# and 24.04 has 3.0.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-resolute AS base
WORKDIR /app
EXPOSE 8080
EXPOSE 8081 
COPY SureFhirLabs_CA.cer /etc/ssl/certs
RUN update-ca-certificates

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY ["nuget.config", "."]
COPY ["FhirLabsApi.csproj", "."]
RUN dotnet restore "FhirLabsApi.csproj"
COPY . . 

# Tell the builds to get dependencies from NuGet. 
ENV GCPDeploy=true 
RUN dotnet build "FhirLabsApi.csproj" -c Release -o /app/build 

FROM build AS publish
RUN dotnet publish "FhirLabsApi.csproj" -c Release -o /app/publish /p:UseAppHost=false


FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .
ENTRYPOINT ["dotnet", "FhirLabsApi.dll"]