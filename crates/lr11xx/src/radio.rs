//! LR11xx RF configuration, transmit and receive modes, and packet-status commands

use crate::{
    Lr11xx, Result,
    ops::{self, Opcode, Status},
};
use arbitrary_int::u24;
use embedded_hal::digital::InputPin;
use embedded_hal_async::{digital::Wait, spi::SpiDevice};

impl<S: SpiDevice<u8>, B: InputPin + Wait> Lr11xx<S, B> {
    /// Sets the RF (PLL) frequency of the sub-GHz radio
    pub async fn set_rf_frequency(&mut self, rf_frequency: u32) -> Result<Status> {
        self.write(Opcode::SetRfFrequency, &rf_frequency.to_be_bytes()).await
    }

    /// Sets the sub-GHz radio in RX mode
    pub async fn set_rx(&mut self, timeout: u24) -> Result<Status> {
        self.write(Opcode::SetRx, &timeout.to_be_bytes()).await
    }

    /// Sets the sub-GHz radio in TX mode, triggering RF packet transmission
    pub async fn set_tx(&mut self, timeout: u24) -> Result<Status> {
        self.write(Opcode::SetTx, &timeout.to_be_bytes()).await
    }

    /// Defines the modem packet type
    pub async fn set_packet_type(&mut self, packet_type: ops::PacketType) -> Result<Status> {
        self.write(Opcode::SetPacketType, &packet_type.raw_value().to_be_bytes())
            .await
    }

    /// Returns the raw packet type the modem runs, with the values of [`ops::PacketType`]
    pub async fn packet_type(&mut self) -> Result<u8> {
        self.cmd(Opcode::GetPacketType).await?;
        let mut data = [0; 1];
        self.read(&mut data).await?;
        Ok(data[0])
    }

    /// Configures LoRa modulation parameters
    pub async fn set_lora_modulation(&mut self, lora_modulation: ops::LoRaModulation) -> Result<Status> {
        self.write(Opcode::SetModulationParams, &lora_modulation.raw_value().to_be_bytes())
            .await
    }

    /// Configures LoRa packet parameters
    pub async fn set_lora_packet(&mut self, lora_packet: ops::LoRaPacket) -> Result<Status> {
        self.write(Opcode::SetPacketParams, &lora_packet.raw_value().to_be_bytes())
            .await
    }

    /// Activates the LoRa CAD feature
    pub async fn set_cad(&mut self) -> Result<Status> {
        self.cmd(Opcode::SetCad).await
    }

    /// Defines LoRa CAD parameters
    pub async fn set_cad_params(&mut self, cad_params: ops::CadParams) -> Result<Status> {
        self.write(Opcode::SetCadParams, &cad_params.raw_value().to_be_bytes())
            .await
    }

    /// Configures LoRa modem RX timeout in symbols
    pub async fn set_lora_synch_timeout(&mut self, symbols: u8) -> Result<Status> {
        self.write(Opcode::SetLoRaSynchTimeout, &symbols.to_be_bytes()).await
    }

    /// Gets the status of the last received LoRa packet
    pub async fn lora_packet_status(&mut self) -> Result<ops::LoRaPacketStatus> {
        self.cmd(Opcode::GetPacketStatus).await?;
        let mut buf = [0; 3];
        self.read(&mut buf).await?;
        Ok(ops::LoRaPacketStatus::new_with_raw_value(u24::from_be_bytes(buf)))
    }

    /// Returns the CRC flag and coding rate of the last explicit header, or the configured ones
    pub async fn lora_rx_header_infos(&mut self) -> Result<ops::LoraRxHeaderInfos> {
        self.cmd(Opcode::GetLoRaRxHeaderInfos).await?;
        let mut buf = [0];
        self.read(&mut buf).await?;
        Ok(ops::LoraRxHeaderInfos::new_with_raw_value(buf[0]))
    }

    /// Returns instantaneous RSSI (RF noise if no packet)
    pub async fn rssi_inst(&mut self) -> Result<u8> {
        self.cmd(Opcode::GetRssiInst).await?;
        let mut buf = [0];
        self.read(&mut buf).await?;
        Ok(buf[0])
    }

    /// Defines if RX timeout stops on Syncword/Header or Preamble
    pub async fn set_stop_timeout_on_preamble(&mut self, stop_timeout_on_preamble: bool) -> Result<Status> {
        self.write(
            Opcode::StopTimeoutOnPreamble,
            &(stop_timeout_on_preamble as u8).to_be_bytes(),
        )
        .await
    }

    /// Returns length and offset of the last received packet
    pub async fn rx_buffer_status(&mut self) -> Result<ops::RxBufferStatus> {
        self.cmd(Opcode::GetRxBufferStatus).await?;
        let mut buf = [0; 2];
        self.read(&mut buf).await?;
        Ok(ops::RxBufferStatus::new_with_raw_value(u16::from_be_bytes(buf)))
    }

    /// Sets LoRa syncword (e.g. 0x12 for private, 0x34 for public)
    pub async fn set_lora_sync_word(&mut self, sync_word: u8) -> Result<Status> {
        self.write(Opcode::SetLoRaSyncWord, &sync_word.to_be_bytes()).await
    }

    /// Periodically opens RX windows
    pub async fn set_rx_duty_cycle(&mut self, rx_duty_cycle: ops::RxDutyCycle) -> Result<Status> {
        self.write(Opcode::SetRxDutyCycle, &rx_duty_cycle.raw_value().to_be_bytes())
            .await
    }

    /// Sets RX Boosted mode (higher current for better sensitivity)
    pub async fn set_rx_boosted(&mut self, rx_boosted: bool) -> Result<Status> {
        self.write(Opcode::SetRxBoosted, &(rx_boosted as u8).to_be_bytes())
            .await
    }

    /// Selects and configures PA supply
    pub async fn set_pa_config(&mut self, pa_config: ops::PaConfig) -> Result<Status> {
        self.write(Opcode::SetPaConfig, &pa_config.raw_value().to_be_bytes())
            .await
    }

    /// Sets TX Power and Ramp Time for the selected PA
    pub async fn set_tx_params(&mut self, tx_params: ops::TxParams) -> Result<Status> {
        self.write(Opcode::SetTxParams, &tx_params.raw_value().to_be_bytes())
            .await
    }

    /// Sets TX continuous wave mode (unmodulated carrier)
    pub async fn set_tx_cw(&mut self) -> Result<Status> {
        self.cmd(Opcode::SetTxCw).await
    }
}
