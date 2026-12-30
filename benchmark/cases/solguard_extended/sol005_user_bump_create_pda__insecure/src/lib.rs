use anchor_lang::prelude::*;

declare_id!("SoLGuardBench005A1111111111111111111111111");

#[program]
pub mod non_canonical_pda_insecure {
    use super::*;

    pub fn verify_escrow_pda(ctx: Context<VerifyEscrow>, bump: u8) -> Result<()> {
        let derived = Pubkey::create_program_address(
            &[b"escrow", ctx.accounts.owner.key.as_ref(), &[bump]],
            ctx.program_id,
        )?;
        require_keys_eq!(derived, ctx.accounts.escrow.key());
        Ok(())
    }
}

#[derive(Accounts)]
pub struct VerifyEscrow<'info> {
    pub owner: Signer<'info>,
    pub escrow: Account<'info, EscrowPda>,
}

#[account]
pub struct EscrowPda {
    pub owner: Pubkey,
}
