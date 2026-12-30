use anchor_lang::prelude::*;
#[program]
pub mod bump_insecure {
    use super::*;
    pub fn set_value(ctx: Context<BumpSeed>, bump: u8) -> Result<()> {
        let address = Pubkey::create_program_address(&[b"data", &[bump]], ctx.program_id)?;
        let _ = address;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct BumpSeed<'info> {
    pub signer: Signer<'info>,
}
