#See https://aka.ms/customizecontainer to learn how to customize your debug container and how Visual Studio uses this Dockerfile to build your images for faster debugging.

# Ubuntu 26.04, not the default image (24.04): post-quantum keys (ML-DSA, ML-KEM, SLH-DSA) need OpenSSL 3.5,
# and 24.04 has 3.0.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-resolute AS base
USER app
WORKDIR /app
EXPOSE 8080
EXPOSE 8081

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
ARG BUILD_CONFIGURATION=Release
WORKDIR /src

COPY ["Tefca.Proxy.Server.csproj", "."]
RUN dotnet restore "Tefca.Proxy.Server.csproj"
COPY . .

RUN dotnet build "Tefca.Proxy.Server.csproj" -c $BUILD_CONFIGURATION -o /app/build

FROM build AS publish
ARG BUILD_CONFIGURATION=Release
RUN dotnet publish "./Tefca.Proxy.Server.csproj" -c $BUILD_CONFIGURATION -o /app/publish /p:UseAppHost=false

FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .
ENTRYPOINT ["dotnet", "Tefca.Proxy.Server.dll"]